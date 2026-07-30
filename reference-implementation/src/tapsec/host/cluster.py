from __future__ import annotations

import json
import os
import signal
import stat
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from ..ipc.client import IPCClient
from ..ipc.cluster import ProcessRecord
from ..ipc.crypto import write_ed25519_keypair
from ..services.config import (
    ClientPolicy,
    DependencyConfig,
    HostHardeningConfig,
    ServiceConfig,
)


@dataclass(frozen=True)
class ServiceIdentity:
    uid: int
    gid: int
    supplementary_gids: tuple[int, ...]


class HostIsolatedServiceCluster:
    """M3 reference cluster with real Linux UID/GID and peer-credential boundaries.

    The cluster deliberately uses numeric identities that do not need entries in
    ``/etc/passwd``. It is intended for an owned Linux laboratory where the
    launcher has permission to chown files and drop privileges. Distinct UIDs on
    one host are a stronger boundary than M2's same-account process separation,
    but they are *not* an A3/A4 independence claim because kernel, host admin,
    storage, power and physical domains remain shared.
    """

    SERVICES = ("anchor", "witness", "state", "authority", "memory")

    SERVICE_IDENTITIES: dict[str, ServiceIdentity] = {
        "anchor": ServiceIdentity(33001, 33001, (33001, 33100)),
        "witness": ServiceIdentity(33002, 33002, (33002, 33100, 33101)),
        "state": ServiceIdentity(33003, 33003, (33003, 33101)),
        "authority": ServiceIdentity(33004, 33004, (33004, 33101)),
        "memory": ServiceIdentity(33005, 33005, (33005, 33101)),
    }
    ANCHOR_BUS_GID = 33100
    WITNESS_BUS_GID = 33101

    CLIENT_ROLES: dict[str, tuple[str, ...]] = {
        "anchor": ("supervisor", "owner", "inspector", "test-harness"),
        "witness": ("supervisor", "owner", "inspector", "test-harness"),
        "state": ("supervisor", "runtime", "owner", "inspector", "test-harness"),
        "authority": (
            "supervisor",
            "runtime",
            "owner",
            "inspector",
            "emergency",
            "test-harness",
        ),
        "memory": (
            "supervisor",
            "runtime",
            "owner",
            "inspector",
            "verifier",
            "test-harness",
        ),
    }

    DEFAULT_RLIMITS = {
        "core": 0,
        "nofile": 256,
        "nproc": 128,
        "fsize": 134_217_728,
        "as": 1_073_741_824,
        "memlock": 0,
    }

    def __init__(
        self,
        root: Path | str,
        *,
        source_root: Path | str | None = None,
        test_mode: bool = True,
        durable_keys: bool | None = None,
        require_seccomp: bool = True,
    ) -> None:
        if os.geteuid() != 0:
            raise PermissionError("M3 host-isolated reference launcher requires root")
        self.root = Path(root).resolve()
        self.source_root = (
            Path(source_root).resolve()
            if source_root
            else Path(__file__).resolve().parents[3]
        )
        self.test_mode = test_mode
        self.durable_keys = (not test_mode) if durable_keys is None else durable_keys
        self.require_seccomp = require_seccomp
        self.services_root = self.root / "services"
        self.public_root = self.root / "public"
        self.client_root = self.root / "root-clients"
        self.log_dir = self.root / "logs"
        self.configs: dict[str, ServiceConfig] = {}
        self.processes: dict[str, ProcessRecord] = {}
        self.client_specs: dict[tuple[str, str], dict[str, str]] = {}
        self.service_key_specs: dict[str, dict[str, str]] = {}
        self._create_root_layout()
        self._make_source_read_only_to_services()
        self.bootstrap()

    @staticmethod
    def _chmod(path: Path, mode: int) -> None:
        os.chmod(path, mode)

    @staticmethod
    def _chown(path: Path, uid: int, gid: int) -> None:
        os.chown(path, uid, gid)

    def _create_root_layout(self) -> None:
        for path, mode in (
            (self.root, 0o711),
            (self.services_root, 0o711),
            (self.public_root, 0o755),
            (self.client_root, 0o700),
            (self.client_root / "private", 0o700),
            (self.client_root / "sequences", 0o700),
            (self.log_dir, 0o700),
        ):
            path.mkdir(parents=True, exist_ok=True)
            self._chown(path, 0, 0)
            self._chmod(path, mode)
        for service, identity in self.SERVICE_IDENTITIES.items():
            base = self.service_dir(service)
            base.mkdir(parents=True, exist_ok=True)
            self._chown(base, identity.uid, identity.gid)
            self._chmod(base, 0o711)
            for name in ("data", "private", "config", "sequence"):
                path = base / name
                path.mkdir(parents=True, exist_ok=True)
                self._chown(path, identity.uid, identity.gid)
                self._chmod(path, 0o700)
            runtime = base / "runtime"
            runtime.mkdir(parents=True, exist_ok=True)
            if service == "anchor":
                self._chown(runtime, identity.uid, self.ANCHOR_BUS_GID)
                self._chmod(runtime, 0o710)
            elif service == "witness":
                self._chown(runtime, identity.uid, self.WITNESS_BUS_GID)
                self._chmod(runtime, 0o710)
            else:
                self._chown(runtime, identity.uid, identity.gid)
                self._chmod(runtime, 0o700)

    def _make_source_read_only_to_services(self) -> None:
        # M3 services only need to import code. They must not be able to mutate
        # the reference source tree even after code execution in one service.
        src = self.source_root / "src"
        if not src.exists():
            raise FileNotFoundError(src)
        for path in [src, *src.rglob("*")]:
            try:
                if path.is_symlink():
                    continue
                if path.is_dir():
                    os.chown(path, 0, 0)
                    os.chmod(path, 0o755)
                elif path.is_file():
                    os.chown(path, 0, 0)
                    mode = stat.S_IMODE(path.stat().st_mode)
                    os.chmod(path, 0o555 if mode & 0o111 else 0o444)
            except FileNotFoundError:
                continue

    def service_dir(self, service: str) -> Path:
        return self.services_root / service

    def runtime_dir(self, service: str) -> Path:
        return self.service_dir(service) / "runtime"

    def data_dir(self, service: str) -> Path:
        return self.service_dir(service) / "data"

    def private_dir(self, service: str) -> Path:
        return self.service_dir(service) / "private"

    def sequence_dir(self, service: str) -> Path:
        return self.service_dir(service) / "sequence"

    def config_path(self, service: str) -> Path:
        return self.service_dir(service) / "config" / "service.json"

    def socket_path(self, service: str) -> Path:
        return self.runtime_dir(service) / f"{service}.sock"

    def database_path(self, service: str) -> Path:
        return self.data_dir(service) / f"{service}.db"

    def _service_response_keypair(self, service: str) -> tuple[Path, Path]:
        identity = self.SERVICE_IDENTITIES[service]
        private = self.private_dir(service) / "response.key"
        public = self.public_root / "services" / f"{service}-response.pub"
        write_ed25519_keypair(private, public, durable=self.durable_keys)
        self._chown(private, identity.uid, identity.gid)
        self._chmod(private, 0o600)
        self.service_key_specs[service] = {
            "private": str(private),
            "public": str(public),
        }
        return private, public

    def _keypair_for_client(
        self,
        *,
        service: str,
        client_id: str,
        owner_uid: int,
        owner_gid: int,
        private_dir: Path,
    ) -> tuple[Path, Path]:
        private = private_dir / f"{service}__{client_id}.key"
        public = self.public_root / "clients" / service / f"{client_id}.pub"
        write_ed25519_keypair(private, public, durable=self.durable_keys)
        self._chown(private, owner_uid, owner_gid)
        self._chmod(private, 0o600)
        return private, public

    def _root_client_policy(
        self,
        service: str,
        role: str,
        *,
        service_public: Path,
    ) -> ClientPolicy:
        client_id = f"{role}-{service}"
        private, public = self._keypair_for_client(
            service=service,
            client_id=client_id,
            owner_uid=0,
            owner_gid=0,
            private_dir=self.client_root / "private",
        )
        sequence = self.client_root / "sequences" / f"{service}__{client_id}.seq"
        self.client_specs[(service, role)] = {
            "service": service,
            "client_id": client_id,
            "role": role,
            "key_path": str(private),
            "service_public_key_path": str(service_public),
            "sequence_path": str(sequence),
            "socket_path": str(self.socket_path(service)),
        }
        return ClientPolicy(
            client_id=client_id,
            role=role,
            public_key_path=str(public),
            allowed_uids=[0],
            allowed_gids=[0],
        )

    def _dependency(
        self,
        *,
        source: str,
        target: str,
        role: str,
        policies: dict[str, list[ClientPolicy]],
        service_public_keys: dict[str, Path],
    ) -> DependencyConfig:
        identity = self.SERVICE_IDENTITIES[source]
        client_id = f"{source}-service"
        private, public = self._keypair_for_client(
            service=target,
            client_id=client_id,
            owner_uid=identity.uid,
            owner_gid=identity.gid,
            private_dir=self.private_dir(source),
        )
        policies[target].append(
            ClientPolicy(
                client_id=client_id,
                role=role,
                public_key_path=str(public),
                allowed_uids=[identity.uid],
                allowed_gids=[identity.gid],
            )
        )
        sequence = self.sequence_dir(source) / f"{target}__{client_id}.seq"
        return DependencyConfig(
            service_id=target,
            socket_path=str(self.socket_path(target)),
            client_id=client_id,
            role=role,
            private_key_path=str(private),
            service_public_key_path=str(service_public_keys[target]),
            sequence_path=str(sequence),
            durable_sequence=not self.test_mode,
        )

    def _finalize_public_tree(self) -> None:
        for path in [self.public_root, *self.public_root.rglob("*")]:
            if path.is_dir():
                os.chown(path, 0, 0)
                os.chmod(path, 0o755)
            elif path.is_file():
                os.chown(path, 0, 0)
                os.chmod(path, 0o644)

    def bootstrap(self) -> None:
        service_keys = {
            service: self._service_response_keypair(service)
            for service in self.SERVICES
        }
        service_public_keys = {service: pair[1] for service, pair in service_keys.items()}
        policies: dict[str, list[ClientPolicy]] = {service: [] for service in self.SERVICES}
        for service, roles in self.CLIENT_ROLES.items():
            for role in roles:
                policies[service].append(
                    self._root_client_policy(
                        service,
                        role,
                        service_public=service_public_keys[service],
                    )
                )
        dependencies: dict[str, dict[str, DependencyConfig]] = {
            service: {} for service in self.SERVICES
        }
        dependencies["witness"]["anchor"] = self._dependency(
            source="witness",
            target="anchor",
            role="witness-service",
            policies=policies,
            service_public_keys=service_public_keys,
        )
        for service in ("state", "authority", "memory"):
            dependencies[service]["witness"] = self._dependency(
                source=service,
                target="witness",
                role="service",
                policies=policies,
                service_public_keys=service_public_keys,
            )

        witness_identity = self.SERVICE_IDENTITIES["witness"]
        witness_record_private = self.private_dir("witness") / "record.key"
        witness_record_public = self.public_root / "services" / "witness-record.pub"
        write_ed25519_keypair(
            witness_record_private,
            witness_record_public,
            durable=self.durable_keys,
        )
        self._chown(
            witness_record_private,
            witness_identity.uid,
            witness_identity.gid,
        )
        self._chmod(witness_record_private, 0o600)
        self._finalize_public_tree()

        for service in self.SERVICES:
            identity = self.SERVICE_IDENTITIES[service]
            if service == "anchor":
                runtime_mode = 0o710
                runtime_gid = self.ANCHOR_BUS_GID
                socket_mode = 0o660
                socket_gid = self.ANCHOR_BUS_GID
            elif service == "witness":
                runtime_mode = 0o710
                runtime_gid = self.WITNESS_BUS_GID
                socket_mode = 0o660
                socket_gid = self.WITNESS_BUS_GID
            else:
                runtime_mode = 0o700
                runtime_gid = identity.gid
                socket_mode = 0o600
                socket_gid = identity.gid
            hardening = HostHardeningConfig(
                expected_uid=identity.uid,
                expected_gid=identity.gid,
                supplementary_gids=list(identity.supplementary_gids),
                require_peer_credentials=True,
                runtime_dir_mode=runtime_mode,
                runtime_dir_gid=runtime_gid,
                socket_mode=socket_mode,
                socket_gid=socket_gid,
                require_no_new_privs=True,
                require_seccomp=self.require_seccomp,
                seccomp_profile="tapsec-service-denylist-v1",
                set_dumpable_zero=True,
                rlimits=dict(self.DEFAULT_RLIMITS),
                isolation_profile="DISTINCT_UID_SAME_KERNEL_ADMIN",
                rollback_anchor_required=service in {
                    "witness",
                    "state",
                    "authority",
                    "memory",
                },
            )
            metadata: dict[str, Any] = {
                "pid_file": str(self.runtime_dir(service) / f"{service}.pid"),
                "response_public_key_path": str(service_public_keys[service]),
                "isolation_profile": hardening.isolation_profile,
                "host_anchor_claim": "HOST_LOCAL_DISTINCT_UID_NOT_A3A4",
            }
            if service == "anchor":
                metadata["witness_record_public_key_path"] = str(witness_record_public)
            config = ServiceConfig(
                service_id=service,
                service_type=service,
                socket_path=str(self.socket_path(service)),
                database_path=str(self.database_path(service)),
                runtime_dir=str(self.runtime_dir(service)),
                clients=policies[service],
                dependencies=dependencies[service],
                response_signing_key_path=str(service_keys[service][0]),
                witness_record_signing_key_path=(
                    str(witness_record_private) if service == "witness" else None
                ),
                witness_record_public_key_path=(
                    str(witness_record_public) if service == "witness" else None
                ),
                test_mode=self.test_mode,
                host_hardening=hardening,
                metadata=metadata,
            )
            path = self.config_path(service)
            config.save(path)
            self._chown(path, identity.uid, identity.gid)
            self._chmod(path, 0o400)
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

    def _setpriv_command(self, service: str) -> list[str]:
        identity = self.SERVICE_IDENTITIES[service]
        groups = ",".join(str(gid) for gid in identity.supplementary_gids)
        return [
            "setpriv",
            "--reuid",
            str(identity.uid),
            "--regid",
            str(identity.gid),
            "--groups",
            groups,
            "--no-new-privs",
            "--bounding-set=-all",
            "--inh-caps=-all",
            "--ambient-caps=-all",
            "--pdeathsig",
            "SIGKILL",
            sys.executable,
            "-m",
            "tapsec.services.runner",
            "--config",
            str(self.config_path(service)),
        ]

    def start_service(self, service: str, *, timeout: float = 12.0, allow_degraded: bool = False) -> None:
        record = self.processes.get(service)
        if record and record.process.poll() is None:
            return
        stdout_path = self.log_dir / f"{service}.stdout.log"
        stderr_path = self.log_dir / f"{service}.stderr.log"
        stdout = stdout_path.open("a", encoding="utf-8")
        stderr = stderr_path.open("a", encoding="utf-8")
        env = {
            **os.environ,
            "PYTHONPATH": str(self.source_root / "src"),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        process = subprocess.Popen(
            self._setpriv_command(service),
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
            service=service,
            process=process,
            stdout_path=stdout_path,
            stderr_path=stderr_path,
        )
        deadline = time.time() + timeout
        socket_path = self.socket_path(service)
        while time.time() < deadline:
            if process.poll() is not None:
                raise RuntimeError(
                    f"service {service} exited rc={process.returncode}; "
                    f"stderr={stderr_path.read_text(errors='replace')}"
                )
            if socket_path.exists():
                try:
                    role = "inspector" if (service, "inspector") in self.client_specs else "owner"
                    health = self.client(service, role).call("__health__")
                    if health.get("status") not in {"FAILED", "UNAVAILABLE"}:
                        return
                    # A witness rollback is an intentional fail-closed state;
                    # the process is still alive and therefore considered started.
                    if service == "witness" and health.get("rollback_detected"):
                        return
                    if allow_degraded and health.get("status") == "FAILED":
                        return
                except Exception:
                    pass
            time.sleep(0.05)
        raise TimeoutError(
            f"service {service} did not become healthy; "
            f"stderr={stderr_path.read_text(errors='replace')}"
        )

    def start(self) -> None:
        self.start_service("anchor")
        self.start_service("witness")
        for service in ("state", "authority", "memory"):
            self.start_service(service)

    def stop_service(
        self,
        service: str,
        *,
        graceful: bool = True,
        timeout: float = 5.0,
    ) -> None:
        record = self.processes.get(service)
        if record is None or record.process.poll() is not None:
            return
        if graceful:
            try:
                os.killpg(record.process.pid, signal.SIGTERM)
            except ProcessLookupError:
                return
        try:
            record.process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(record.process.pid, signal.SIGKILL)
            record.process.wait(timeout=timeout)

    def kill_service(self, service: str) -> None:
        record = self.processes[service]
        if record.process.poll() is None:
            os.killpg(record.process.pid, signal.SIGKILL)
            record.process.wait(timeout=5)

    def restart_service(self, service: str, *, allow_degraded: bool = False) -> None:
        self.stop_service(service, graceful=True)
        self.start_service(service, allow_degraded=allow_degraded)

    def stop(self) -> None:
        for service in reversed(self.SERVICES):
            self.stop_service(service, graceful=True)

    def topology(self) -> dict[str, Any]:
        services: dict[str, Any] = {}
        for service in self.SERVICES:
            identity = self.SERVICE_IDENTITIES[service]
            record = self.processes.get(service)
            sock = self.socket_path(service)
            db = self.database_path(service)
            services[service] = {
                "pid": record.process.pid if record and record.process.poll() is None else None,
                "uid": identity.uid,
                "gid": identity.gid,
                "supplementary_gids": list(identity.supplementary_gids),
                "socket": str(sock),
                "socket_owner": self._stat_owner(sock),
                "database": str(db),
                "database_owner": self._stat_owner(db),
                "private_key_owner": self._stat_owner(
                    Path(self.service_key_specs[service]["private"])
                ),
                "response_public_key": self.service_key_specs[service]["public"],
            }
        live_pids = {row["pid"] for row in services.values() if row["pid"] is not None}
        return {
            "root": str(self.root),
            "services": services,
            "distinct_pids": len(live_pids),
            "distinct_uids": len({row["uid"] for row in services.values()}),
            "distinct_databases": len({row["database"] for row in services.values()}),
            "transport": "AF_UNIX",
            "kernel_peer_credentials": True,
            "no_new_privs": True,
            "capability_bounding_set": "empty",
            "seccomp_profile": "tapsec-service-denylist-v1" if self.require_seccomp else None,
            "failure_domain": "DISTINCT_UID_SAME_KERNEL_ADMIN",
            "a3a4_claim": False,
        }

    @staticmethod
    def _stat_owner(path: Path) -> dict[str, Any] | None:
        if not path.exists():
            return None
        st = path.stat()
        return {
            "uid": st.st_uid,
            "gid": st.st_gid,
            "mode": oct(stat.S_IMODE(st.st_mode)),
        }

    def health(self) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for service in self.SERVICES:
            try:
                result[service] = self.client(service, "inspector").call("__health__")
            except Exception as exc:
                result[service] = {"status": "UNAVAILABLE", "error": str(exc)}
        return result

    def __enter__(self) -> "HostIsolatedServiceCluster":
        self.start()
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.stop()
