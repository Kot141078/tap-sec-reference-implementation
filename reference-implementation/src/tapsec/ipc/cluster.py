from __future__ import annotations

import os
import signal
import stat
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..services.config import ClientPolicy, DependencyConfig, ServiceConfig
from .client import IPCClient
from .crypto import write_ed25519_keypair


@dataclass
class ProcessRecord:
    service: str
    process: subprocess.Popen[str]
    stdout_path: Path
    stderr_path: Path


class ServiceCluster:
    """Owned-system local M2 process cluster for tests and reference execution.

    Each service has a separate process, SQLite database and Ed25519 response
    key. Each client identity has a separate request-signing key. The current
    reference launcher may still run all processes under one OS account; that
    is explicitly PROCESS_ONLY isolation, not an A3/A4 failure-domain claim.
    """

    SERVICES = ("witness", "state", "authority", "memory")

    CLIENT_ROLES: dict[str, tuple[str, ...]] = {
        "witness": ("supervisor", "owner", "inspector", "test-harness"),
        "state": ("supervisor", "runtime", "owner", "inspector", "test-harness"),
        "authority": ("supervisor", "runtime", "owner", "inspector", "emergency", "test-harness"),
        "memory": ("supervisor", "runtime", "owner", "inspector", "verifier", "test-harness"),
    }

    def __init__(
        self,
        root: Path | str,
        *,
        source_root: Path | str | None = None,
        test_mode: bool = True,
        durable_keys: bool | None = None,
    ):
        self.root = Path(root).resolve()
        self.source_root = (
            Path(source_root).resolve()
            if source_root
            else Path(__file__).resolve().parents[3]
        )
        self.runtime_dir = self.root / "runtime"
        self.data_dir = self.root / "data"
        self.key_dir = self.root / "keys"
        self.private_key_dir = self.key_dir / "private"
        self.public_key_dir = self.key_dir / "public"
        self.sequence_dir = self.root / "sequences"
        self.config_dir = self.root / "configs"
        self.log_dir = self.root / "logs"
        for path in (
            self.root,
            self.runtime_dir,
            self.data_dir,
            self.key_dir,
            self.private_key_dir,
            self.public_key_dir,
            self.sequence_dir,
            self.config_dir,
            self.log_dir,
        ):
            path.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.chmod(path, 0o700)
        self.test_mode = test_mode
        self.durable_keys = (not test_mode) if durable_keys is None else durable_keys
        self.processes: dict[str, ProcessRecord] = {}
        self.configs: dict[str, ServiceConfig] = {}
        self.client_specs: dict[tuple[str, str], dict[str, str]] = {}
        self.service_key_specs: dict[str, dict[str, str]] = {}
        self.bootstrap()

    def _service_response_keypair(self, service: str) -> tuple[Path, Path]:
        private_path = self.private_key_dir / "services" / f"{service}-response.key"
        public_path = self.public_key_dir / "services" / f"{service}-response.pub"
        write_ed25519_keypair(
            private_path,
            public_path,
            durable=self.durable_keys,
        )
        self.service_key_specs[service] = {
            "private": str(private_path),
            "public": str(public_path),
        }
        return private_path, public_path

    def _client_keypair(self, service: str, client_id: str) -> tuple[Path, Path]:
        private_path = self.private_key_dir / "clients" / service / f"{client_id}.key"
        public_path = self.public_key_dir / "clients" / service / f"{client_id}.pub"
        write_ed25519_keypair(
            private_path,
            public_path,
            durable=self.durable_keys,
        )
        return private_path, public_path

    def _client_policy(
        self,
        service: str,
        role: str,
        *,
        service_public_key_path: Path,
        client_id: str | None = None,
    ) -> ClientPolicy:
        client_id = client_id or f"{role}-{service}"
        private_key, public_key = self._client_keypair(service, client_id)
        self.client_specs[(service, role)] = {
            "service": service,
            "client_id": client_id,
            "role": role,
            "key_path": str(private_key),
            "client_public_key_path": str(public_key),
            "service_public_key_path": str(service_public_key_path),
            "sequence_path": str(self.sequence_dir / f"{service}__{client_id}.seq"),
            "socket_path": str(self.runtime_dir / f"{service}.sock"),
        }
        return ClientPolicy(
            client_id=client_id,
            role=role,
            public_key_path=str(public_key),
        )

    def bootstrap(self) -> None:
        service_keys = {
            service: self._service_response_keypair(service)
            for service in self.SERVICES
        }
        policies: dict[str, list[ClientPolicy]] = {
            service: [] for service in self.SERVICES
        }
        for service, roles in self.CLIENT_ROLES.items():
            service_public = service_keys[service][1]
            for role in roles:
                policies[service].append(
                    self._client_policy(
                        service,
                        role,
                        service_public_key_path=service_public,
                    )
                )

        dependencies: dict[str, dict[str, DependencyConfig]] = {
            service: {} for service in self.SERVICES
        }
        witness_public = service_keys["witness"][1]
        for service in ("state", "authority", "memory"):
            client_id = f"{service}-service"
            private_key, public_key = self._client_keypair("witness", client_id)
            policies["witness"].append(
                ClientPolicy(
                    client_id=client_id,
                    role="service",
                    public_key_path=str(public_key),
                )
            )
            dependencies[service]["witness"] = DependencyConfig(
                service_id="witness",
                socket_path=str(self.runtime_dir / "witness.sock"),
                client_id=client_id,
                role="service",
                private_key_path=str(private_key),
                service_public_key_path=str(witness_public),
                sequence_path=str(self.sequence_dir / f"witness__{client_id}.seq"),
                durable_sequence=not self.test_mode,
            )

        witness_record_private = self.private_key_dir / "services" / "witness-record.key"
        witness_record_public = self.public_key_dir / "services" / "witness-record.pub"
        write_ed25519_keypair(
            witness_record_private,
            witness_record_public,
            durable=self.durable_keys,
        )

        for service in self.SERVICES:
            response_private, response_public = service_keys[service]
            config = ServiceConfig(
                service_id=service,
                service_type=service,
                socket_path=str(self.runtime_dir / f"{service}.sock"),
                database_path=str(self.data_dir / f"{service}.db"),
                runtime_dir=str(self.runtime_dir),
                clients=policies[service],
                dependencies=dependencies[service],
                response_signing_key_path=str(response_private),
                witness_record_signing_key_path=(
                    str(witness_record_private) if service == "witness" else None
                ),
                witness_record_public_key_path=(
                    str(witness_record_public) if service == "witness" else None
                ),
                test_mode=self.test_mode,
                metadata={
                    "pid_file": str(self.runtime_dir / f"{service}.pid"),
                    "response_public_key_path": str(response_public),
                    "isolation_profile": "PROCESS_ONLY_SAME_OS_ACCOUNT",
                },
            )
            path = self.config_dir / f"{service}.json"
            config.save(path)
            os.chmod(path, 0o600)
            self.configs[service] = config

    def client(self, service: str, role: str) -> IPCClient:
        spec = self.client_specs[(service, role)]
        return IPCClient(
            service=service,
            socket_path=spec["socket_path"],
            client_id=spec["client_id"],
            role=spec["role"],
            key_path=spec["key_path"],
            service_public_key_path=spec["service_public_key_path"],
            sequence_path=spec["sequence_path"],
            durable_sequence=not self.test_mode,
        )

    def start_service(self, service: str, *, timeout: float = 8.0) -> None:
        record = self.processes.get(service)
        if record and record.process.poll() is None:
            return
        socket_path = self.runtime_dir / f"{service}.sock"
        try:
            socket_mode = socket_path.lstat().st_mode
        except FileNotFoundError:
            pass
        else:
            if not stat.S_ISSOCK(socket_mode):
                raise RuntimeError(
                    f"refusing to replace non-socket path: {socket_path}"
                )
        stdout_path = self.log_dir / f"{service}.stdout.log"
        stderr_path = self.log_dir / f"{service}.stderr.log"
        stdout = stdout_path.open("a", encoding="utf-8")
        stderr = stderr_path.open("a", encoding="utf-8")
        env = {**os.environ, "PYTHONPATH": str(self.source_root / "src")}
        process = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "tapsec.services.runner",
                "--config",
                str(self.config_dir / f"{service}.json"),
            ],
            cwd=self.source_root,
            env=env,
            text=True,
            stdout=stdout,
            stderr=stderr,
            start_new_session=True,
        )
        stdout.close()
        stderr.close()
        self.processes[service] = ProcessRecord(
            service, process, stdout_path, stderr_path
        )
        deadline = time.time() + timeout
        while time.time() < deadline:
            if process.poll() is not None:
                raise RuntimeError(
                    f"service {service} exited rc={process.returncode}; "
                    f"stderr={stderr_path.read_text(errors='replace')}"
                )
            if socket_path.exists():
                try:
                    role = (
                        "inspector"
                        if (service, "inspector") in self.client_specs
                        else "owner"
                    )
                    self.client(service, role).call("__health__")
                    return
                except Exception:
                    pass
            time.sleep(0.05)
        raise TimeoutError(f"service {service} did not become healthy")

    def start(self) -> None:
        self.start_service("witness")
        for service in ("state", "authority", "memory"):
            self.start_service(service)

    def stop_service(
        self, service: str, *, graceful: bool = True, timeout: float = 5.0
    ) -> None:
        record = self.processes.get(service)
        if record is None:
            return
        process = record.process
        if process.poll() is not None:
            return
        if graceful:
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                return
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=timeout)

    def kill_service(self, service: str) -> None:
        record = self.processes[service]
        if record.process.poll() is None:
            os.killpg(record.process.pid, signal.SIGKILL)
            record.process.wait(timeout=5)

    def restart_service(self, service: str) -> None:
        self.stop_service(service, graceful=True)
        self.start_service(service)

    def stop(self) -> None:
        for service in reversed(self.SERVICES):
            self.stop_service(service, graceful=True)

    def topology(self) -> dict[str, Any]:
        services: dict[str, Any] = {}
        for service in self.SERVICES:
            record = self.processes.get(service)
            socket_path = self.runtime_dir / f"{service}.sock"
            db = self.data_dir / f"{service}.db"
            services[service] = {
                "pid": (
                    record.process.pid
                    if record and record.process.poll() is None
                    else None
                ),
                "socket": str(socket_path),
                "socket_mode": (
                    oct(stat.S_IMODE(socket_path.stat().st_mode))
                    if socket_path.exists()
                    else None
                ),
                "database": str(db),
                "database_mode": (
                    oct(stat.S_IMODE(db.stat().st_mode)) if db.exists() else None
                ),
                "response_public_key": self.service_key_specs[service]["public"],
            }
        return {
            "root": str(self.root),
            "services": services,
            "distinct_pids": len(
                {v["pid"] for v in services.values() if v["pid"] is not None}
            ),
            "distinct_databases": len({v["database"] for v in services.values()}),
            "transport": "AF_UNIX",
            "network_listener": False,
            "request_authentication": "Ed25519 client signatures",
            "response_authentication": "Ed25519 service signatures",
            "isolation_profile": "PROCESS_ONLY_SAME_OS_ACCOUNT",
        }

    def health(self) -> dict[str, Any]:
        result = {}
        for service in self.SERVICES:
            role = (
                "inspector"
                if (service, "inspector") in self.client_specs
                else "owner"
            )
            try:
                result[service] = self.client(service, role).call("__health__")
            except Exception as exc:
                result[service] = {"status": "UNAVAILABLE", "error": str(exc)}
        return result

    def __enter__(self) -> "ServiceCluster":
        self.start()
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.stop()
