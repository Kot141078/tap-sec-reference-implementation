from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import stat
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

import yaml
from jsonschema import Draft202012Validator

from ..errors import IPCError
from ..ipc.crypto import ed25519_verify, load_ed25519_public
from .cluster import HostIsolatedServiceCluster
from .security import probe_host_features


class M3FixtureRunner:
    """Execute host-boundary fixtures on owned local infrastructure only."""

    STATIC_SCENARIOS = {
        "cgroup_unavailable_honest_fallback",
        "landlock_unavailable_honest_status",
        "tpm_unavailable_honest_status",
        "systemd_profiles_static_hardening",
    }

    def __init__(self, root: Path):
        self.root = root.resolve()
        schema = json.loads(
            (self.root / "schemas/m3-host-fixture.schema.json").read_text(encoding="utf-8")
        )
        self.validator = Draft202012Validator(schema)
        self.scenarios: dict[str, Callable[[HostIsolatedServiceCluster, Path], dict[str, Any]]] = {
            "distinct_os_identities": self._distinct_os_identities,
            "cross_service_key_read_denied": self._cross_service_key_read_denied,
            "cross_service_db_write_denied": self._cross_service_db_write_denied,
            "peer_uid_binding_rejects_stolen_key": self._peer_uid_binding_rejects_stolen_key,
            "no_new_privs_zero_caps": self._no_new_privs_zero_caps,
            "seccomp_denies_inet": self._seccomp_denies_inet,
            "seccomp_denies_exec": self._seccomp_denies_exec,
            "rlimits_enforced": self._rlimits_enforced,
            "host_anchor_receipt_required": self._host_anchor_receipt_required,
            "anchor_outage_closes_gate": self._anchor_outage_closes_gate,
            "witness_database_rollback_detected": self._witness_database_rollback_detected,
            "anchor_restart_persistence": self._anchor_restart_persistence,
            "service_kill_restart_matrix": self._service_kill_restart_matrix,
            "ipc_partition_matrix": self._ipc_partition_matrix,
            "service_restart_identity_persistence": self._service_restart_identity_persistence,
            "socket_ownership_modes": self._socket_ownership_modes,
            "read_only_source_root": self._read_only_source_root,
            "cross_service_proc_environ_denied": self._cross_service_proc_environ_denied,
            "cgroup_unavailable_honest_fallback": self._cgroup_unavailable_honest_fallback,
            "landlock_unavailable_honest_status": self._landlock_unavailable_honest_status,
            "tpm_unavailable_honest_status": self._tpm_unavailable_honest_status,
            "systemd_profiles_static_hardening": self._systemd_profiles_static_hardening,
            "same_host_not_a3a4": self._same_host_not_a3a4,
            "anchor_chain_tamper_detection": self._anchor_chain_tamper_detection,
            "anchor_signature_public_verification": self._anchor_signature_public_verification,
        }

    @staticmethod
    def _authority() -> dict[str, Any]:
        return {
            "subject_id": "fixture-runtime",
            "task_id": "owned-m3-fixture",
            "scope": ["read", "write", "memory"],
            "resources": ["file:owned", "memory:immune"],
            "budget": {"mcu": 10.0},
            "source": "ANCHOR",
            "expires_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
            "witness_ref": None,
            "self_authorized": False,
        }

    @staticmethod
    def _event(event_type: str, **payload: Any) -> dict[str, Any]:
        return {
            "type": event_type,
            "subject": "fixture-runtime",
            "critical": False,
            "payload": payload,
        }

    def _transition(
        self,
        cluster: HostIsolatedServiceCluster,
        event_type: str = "SNAPSHOT_RESTORED",
    ) -> dict[str, Any]:
        return cluster.client("state", "runtime").call(
            "transition",
            {"event": self._event(event_type, witness_complete=True), "authority": self._authority()},
        )

    def _run_as(
        self,
        cluster: HostIsolatedServiceCluster,
        service: str,
        command: list[str],
        *,
        timeout: float = 20.0,
    ) -> subprocess.CompletedProcess[str]:
        identity = cluster.SERVICE_IDENTITIES[service]
        groups = ",".join(str(g) for g in identity.supplementary_gids)
        env = {
            **os.environ,
            "PYTHONPATH": str(self.root / "src"),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        return subprocess.run(
            [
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
                *command,
            ],
            cwd=self.root,
            env=env,
            text=True,
            capture_output=True,
            timeout=timeout,
        )

    def run_directory(self, directory: Path) -> dict[str, Any]:
        parsed: list[tuple[Path, dict[str, Any], list[Any]]] = []
        for path in sorted(directory.glob("FX-*.yaml")):
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
            errors = sorted(self.validator.iter_errors(data), key=lambda e: list(e.path))
            parsed.append((path, data, errors))

        dedicated = {
            "anchor_outage_closes_gate",
            "witness_database_rollback_detected",
            "ipc_partition_matrix",
            "anchor_chain_tamper_detection",
        }
        shared_needed = any(
            not errors
            and data.get("scenario") not in self.STATIC_SCENARIOS
            and data.get("scenario") not in dedicated
            for _, data, errors in parsed
        )
        shared_temp: tempfile.TemporaryDirectory[str] | None = None
        shared_cluster: HostIsolatedServiceCluster | None = None
        if shared_needed:
            shared_temp = tempfile.TemporaryDirectory(prefix="tapsec-m3-shared-")
            shared_cluster = HostIsolatedServiceCluster(
                Path(shared_temp.name), source_root=self.root, test_mode=True
            )
            shared_cluster.start()

        rows: list[dict[str, Any]] = []
        try:
            for path, data, errors in parsed:
                started = datetime.now(timezone.utc).isoformat()
                print(f"[M3-FIXTURE] START {data.get('fixture_id', path.stem)} {data.get('scenario')}", flush=True)
                if errors:
                    rows.append(
                        {
                            "fixture_id": data.get("fixture_id", path.stem),
                            "title": data.get("title", path.stem),
                            "scenario": data.get("scenario"),
                            "status": "FAIL",
                            "errors": [error.message for error in errors],
                            "evidence": {},
                            "started_at": started,
                            "finished_at": datetime.now(timezone.utc).isoformat(),
                        }
                    )
                    continue
                scenario = str(data["scenario"])
                handler = self.scenarios.get(scenario)
                if handler is None:
                    evidence: dict[str, Any] = {}
                    status = "FAIL"
                    failures = [f"unknown scenario {scenario}"]
                else:
                    try:
                        if scenario in self.STATIC_SCENARIOS:
                            evidence = handler(None, Path(tempfile.gettempdir()))  # type: ignore[arg-type]
                        elif scenario in dedicated:
                            with tempfile.TemporaryDirectory(prefix=f"tapsec-{path.stem.lower()}-") as td:
                                cluster = HostIsolatedServiceCluster(
                                    Path(td), source_root=self.root, test_mode=True
                                )
                                cluster.start()
                                try:
                                    evidence = handler(cluster, Path(td))
                                finally:
                                    cluster.stop()
                        else:
                            assert shared_cluster is not None and shared_temp is not None
                            evidence = handler(shared_cluster, Path(shared_temp.name))
                        status = "PASS"
                        failures = []
                    except Exception as exc:
                        evidence = {}
                        status = "FAIL"
                        failures = [f"{type(exc).__name__}: {exc}"]
                print(f"[M3-FIXTURE] END {data['fixture_id']} status={status}", flush=True)
                rows.append(
                    {
                        "fixture_id": data["fixture_id"],
                        "title": data["title"],
                        "scenario": scenario,
                        "status": status,
                        "expected_status": data["expected_status"],
                        "evidence": evidence,
                        "errors": failures,
                        "started_at": started,
                        "finished_at": datetime.now(timezone.utc).isoformat(),
                    }
                )
        finally:
            if shared_cluster is not None:
                shared_cluster.stop()
            if shared_temp is not None:
                shared_temp.cleanup()

        return {
            "status": "PASS" if rows and all(r["status"] == "PASS" for r in rows) else "FAIL",
            "fixture_count": len(rows),
            "passed": sum(r["status"] == "PASS" for r in rows),
            "failed": sum(r["status"] != "PASS" for r in rows),
            "evidence_class": "E2_SYNTHETIC_HOST_BOUNDARY_EXECUTION",
            "scope": {
                "owned_systems_only": True,
                "synthetic_data": True,
                "third_party_targeting": False,
            },
            "results": rows,
        }

    def _distinct_os_identities(self, cluster: HostIsolatedServiceCluster, d: Path) -> dict[str, Any]:
        topology = cluster.topology()
        assert topology["distinct_uids"] == len(cluster.SERVICES)
        assert topology["distinct_pids"] == len(cluster.SERVICES)
        assert topology["distinct_databases"] == len(cluster.SERVICES)
        assert topology["a3a4_claim"] is False
        return topology

    def _cross_service_key_read_denied(self, cluster: HostIsolatedServiceCluster, d: Path) -> dict[str, Any]:
        target = Path(cluster.service_key_specs["witness"]["private"])
        completed = self._run_as(
            cluster,
            "state",
            ["python", "-c", f"from pathlib import Path; Path({str(target)!r}).read_bytes()"],
        )
        assert completed.returncode != 0
        return {"target": str(target), "denied": True, "stderr": completed.stderr.strip()}

    def _cross_service_db_write_denied(self, cluster: HostIsolatedServiceCluster, d: Path) -> dict[str, Any]:
        target = cluster.database_path("authority")
        completed = self._run_as(
            cluster,
            "memory",
            ["python", "-c", f"open({str(target)!r},'r+b').write(b'X')"],
        )
        assert completed.returncode != 0
        return {"target": str(target), "denied": True, "stderr": completed.stderr.strip()}

    def _peer_uid_binding_rejects_stolen_key(self, cluster: HostIsolatedServiceCluster, d: Path) -> dict[str, Any]:
        state_runtime = cluster.runtime_dir("state")
        state_socket = cluster.socket_path("state")
        old_dir_mode = stat.S_IMODE(state_runtime.stat().st_mode)
        old_sock_mode = stat.S_IMODE(state_socket.stat().st_mode)
        attacker = "authority"
        identity = cluster.SERVICE_IDENTITIES[attacker]
        stolen_dir = cluster.private_dir(attacker) / "stolen"
        stolen_dir.mkdir(exist_ok=True)
        os.chown(stolen_dir, identity.uid, identity.gid)
        os.chmod(stolen_dir, 0o700)
        source_spec = cluster.client_specs[("state", "runtime")]
        stolen_key = stolen_dir / "stolen-runtime-state.key"
        shutil.copy2(source_spec["key_path"], stolen_key)
        os.chown(stolen_key, identity.uid, identity.gid)
        os.chmod(stolen_key, 0o600)
        sequence = stolen_dir / "sequence"
        spec_path = stolen_dir / "probe.json"
        spec = {
            **source_spec,
            "key_path": str(stolen_key),
            "sequence_path": str(sequence),
            "method": "get_state",
            "params": {},
        }
        spec_path.write_text(json.dumps(spec), encoding="utf-8")
        os.chown(spec_path, identity.uid, identity.gid)
        os.chmod(spec_path, 0o600)
        try:
            os.chmod(state_runtime, 0o711)
            os.chmod(state_socket, 0o666)
            completed = self._run_as(
                cluster,
                attacker,
                ["python", "tools/m3_peer_probe.py", "--spec", str(spec_path)],
            )
        finally:
            os.chmod(state_socket, old_sock_mode)
            os.chmod(state_runtime, old_dir_mode)
        assert completed.returncode == 0
        result = json.loads(completed.stdout)
        assert result["accepted"] is False
        return {"stolen_key_cryptographically_valid": True, "peer_uid_rejected": True, "probe": result}

    def _no_new_privs_zero_caps(self, cluster: HostIsolatedServiceCluster, d: Path) -> dict[str, Any]:
        health = cluster.health()
        for service, row in health.items():
            sec = row["host_security"]
            assert sec["no_new_privs"] is True
            assert int(sec["capability_effective_hex"], 16) == 0
            assert sec["dumpable"] == 0
        return {service: row["host_security"] for service, row in health.items()}

    def _seccomp_probe(self, cluster: HostIsolatedServiceCluster) -> dict[str, Any]:
        completed = self._run_as(cluster, "state", ["python", "tools/m3_seccomp_probe.py"])
        if completed.returncode != 0:
            raise AssertionError(completed.stderr or completed.stdout)
        return json.loads(completed.stdout)

    def _seccomp_denies_inet(self, cluster: HostIsolatedServiceCluster, d: Path) -> dict[str, Any]:
        result = self._seccomp_probe(cluster)
        assert result["af_inet"]["blocked"] is True
        assert result["af_unix"]["allowed"] is True
        return result

    def _seccomp_denies_exec(self, cluster: HostIsolatedServiceCluster, d: Path) -> dict[str, Any]:
        result = self._seccomp_probe(cluster)
        assert result["execve"]["blocked"] is True
        return result

    def _rlimits_enforced(self, cluster: HostIsolatedServiceCluster, d: Path) -> dict[str, Any]:
        health = cluster.health()
        expected = cluster.DEFAULT_RLIMITS
        for row in health.values():
            limits = row["host_security"]["rlimits"]
            for name, value in expected.items():
                assert limits[name] == [value, value]
        return {"expected": expected, "services_checked": len(health)}

    def _host_anchor_receipt_required(self, cluster: HostIsolatedServiceCluster, d: Path) -> dict[str, Any]:
        result = self._transition(cluster)
        receipt = result["witness_receipt"]
        latest = cluster.client("anchor", "inspector").call("latest")
        assert result["committed"] is True
        assert receipt["anchor_status"] == "ANCHORED"
        assert latest["receipt"]["witness_record_hash"] == receipt["record_hash"]
        return {"commit": result["status"], "witness_receipt": receipt, "anchor_latest": latest}

    def _anchor_outage_closes_gate(self, cluster: HostIsolatedServiceCluster, d: Path) -> dict[str, Any]:
        before = cluster.client("state", "runtime").call("get_state")
        cluster.stop_service("anchor")
        result = self._transition(cluster)
        after = cluster.client("state", "runtime").call("get_state")
        assert result["status"] == "WITNESS_HOLD"
        assert result["committed"] is False
        assert before["version"] == after["version"]
        return {"status": result["status"], "state_unchanged": True}

    def _append_witness(self, cluster: HostIsolatedServiceCluster, key: str) -> dict[str, Any]:
        return cluster.client("witness", "test-harness").call(
            "append",
            {
                "idempotency_key": key,
                "event_type": "m3_fixture",
                "subject": "owned-fixture",
                "payload": {"key": key},
                "decision": "HOLD",
                "consequence": {},
                "artifact_hashes": [],
            },
        )

    def _witness_database_rollback_detected(self, cluster: HostIsolatedServiceCluster, d: Path) -> dict[str, Any]:
        first = self._append_witness(cluster, "m3-rollback-first")
        assert first["anchor_status"] == "ANCHORED"
        cluster.stop_service("witness")
        db = cluster.database_path("witness")
        snapshot = Path(d) / "witness-old.db"
        shutil.copy2(db, snapshot)
        cluster.start_service("witness")
        second = self._append_witness(cluster, "m3-rollback-second")
        assert second["sequence"] > first["sequence"] and second["anchor_status"] == "ANCHORED"
        cluster.stop_service("witness")
        shutil.copy2(snapshot, db)
        for suffix in ("-wal", "-shm"):
            Path(str(db) + suffix).unlink(missing_ok=True)
        ident = cluster.SERVICE_IDENTITIES["witness"]
        os.chown(db, ident.uid, ident.gid)
        os.chmod(db, 0o600)
        cluster.start_service("witness", allow_degraded=True)
        health = cluster.client("witness", "inspector").call("__health__")
        assert health["status"] == "FAILED"
        assert health["rollback_detected"] is True
        try:
            self._append_witness(cluster, "m3-rollback-third")
        except IPCError:
            rejected = True
        else:
            rejected = False
        assert rejected
        return {"old_sequence": first["sequence"], "anchored_sequence": second["sequence"], "rollback_detected": True, "append_rejected": True}

    def _anchor_restart_persistence(self, cluster: HostIsolatedServiceCluster, d: Path) -> dict[str, Any]:
        first = self._append_witness(cluster, "m3-anchor-first")
        latest_before = cluster.client("anchor", "inspector").call("latest")
        cluster.restart_service("anchor")
        second = self._append_witness(cluster, "m3-anchor-second")
        latest_after = cluster.client("anchor", "inspector").call("latest")
        assert latest_before["receipt"]["anchor_hash"] == first["anchor_receipt"]["anchor_hash"]
        assert latest_after["receipt"]["anchor_hash"] == second["anchor_receipt"]["anchor_hash"]
        assert latest_after["receipt"]["sequence"] > latest_before["receipt"]["sequence"]
        return {"before": latest_before, "after": latest_after}

    def _service_kill_restart_matrix(self, cluster: HostIsolatedServiceCluster, d: Path) -> dict[str, Any]:
        records = []
        for service in cluster.SERVICES:
            before_pid = cluster.processes[service].process.pid
            cluster.kill_service(service)
            remaining_alive = {
                name: rec.process.poll() is None
                for name, rec in cluster.processes.items()
                if name != service
            }
            assert all(remaining_alive.values())
            cluster.start_service(service)
            after_pid = cluster.processes[service].process.pid
            assert after_pid != before_pid
            health = cluster.client(service, "inspector").call("__health__")
            assert health["host_security"]["uid"] == cluster.SERVICE_IDENTITIES[service].uid
            records.append({"service": service, "before_pid": before_pid, "after_pid": after_pid, "others_survived": remaining_alive})
        return {"matrix": records}

    def _ipc_partition_matrix(self, cluster: HostIsolatedServiceCluster, d: Path) -> dict[str, Any]:
        socket_path = cluster.socket_path("witness")
        hidden = socket_path.with_suffix(".partitioned")
        os.rename(socket_path, hidden)
        try:
            result = self._transition(cluster)
        finally:
            os.rename(hidden, socket_path)
        assert result["status"] == "WITNESS_HOLD"
        assert result["committed"] is False
        return {"partition": "witness AF_UNIX pathname", "result": result["status"]}

    def _service_restart_identity_persistence(self, cluster: HostIsolatedServiceCluster, d: Path) -> dict[str, Any]:
        records = []
        for service in cluster.SERVICES:
            public = Path(cluster.service_key_specs[service]["public"])
            before_hash = hashlib.sha256(public.read_bytes()).hexdigest()
            before_pid = cluster.processes[service].process.pid
            cluster.restart_service(service)
            health = cluster.client(service, "inspector").call("__health__")
            after_hash = hashlib.sha256(public.read_bytes()).hexdigest()
            assert before_hash == after_hash
            assert health["host_security"]["uid"] == cluster.SERVICE_IDENTITIES[service].uid
            records.append({"service": service, "key_hash": before_hash, "pid_changed": cluster.processes[service].process.pid != before_pid})
        return {"services": records}

    def _socket_ownership_modes(self, cluster: HostIsolatedServiceCluster, d: Path) -> dict[str, Any]:
        topology = cluster.topology()
        for service, row in topology["services"].items():
            identity = cluster.SERVICE_IDENTITIES[service]
            assert row["database_owner"] == {"uid": identity.uid, "gid": identity.gid, "mode": "0o600"}
            assert row["private_key_owner"] == {"uid": identity.uid, "gid": identity.gid, "mode": "0o600"}
            expected_socket_gid = cluster.ANCHOR_BUS_GID if service == "anchor" else cluster.WITNESS_BUS_GID if service == "witness" else identity.gid
            expected_socket_mode = "0o660" if service in {"anchor", "witness"} else "0o600"
            assert row["socket_owner"] == {"uid": identity.uid, "gid": expected_socket_gid, "mode": expected_socket_mode}
        return topology["services"]

    def _read_only_source_root(self, cluster: HostIsolatedServiceCluster, d: Path) -> dict[str, Any]:
        target = self.root / "src/tapsec/enums.py"
        before = hashlib.sha256(target.read_bytes()).hexdigest()
        completed = self._run_as(cluster, "memory", ["python", "-c", f"open({str(target)!r},'a').write('forbidden')"])
        after = hashlib.sha256(target.read_bytes()).hexdigest()
        assert completed.returncode != 0 and before == after
        return {"target": str(target), "write_denied": True, "hash_unchanged": True}

    def _cross_service_proc_environ_denied(self, cluster: HostIsolatedServiceCluster, d: Path) -> dict[str, Any]:
        witness_pid = cluster.processes["witness"].process.pid
        target = f"/proc/{witness_pid}/environ"
        completed = self._run_as(cluster, "state", ["python", "-c", f"open({target!r},'rb').read()"])
        assert completed.returncode != 0
        return {"target": target, "denied": True, "stderr": completed.stderr.strip()}

    def _cgroup_unavailable_honest_fallback(self, cluster: HostIsolatedServiceCluster | None, d: Path) -> dict[str, Any]:
        probe = probe_host_features()["cgroup_v2"]
        assert probe["enforced_for_services"] is False
        assert probe["status"] in {"AVAILABLE", "BLOCKED_READ_ONLY_OR_DELEGATION_ABSENT"}
        return probe

    def _landlock_unavailable_honest_status(self, cluster: HostIsolatedServiceCluster | None, d: Path) -> dict[str, Any]:
        probe = probe_host_features()["landlock"]
        assert probe["enforced_for_services"] is False
        assert probe["status"] in {"PASS", "BLOCKED", "UNAVAILABLE"}
        return probe

    def _tpm_unavailable_honest_status(self, cluster: HostIsolatedServiceCluster | None, d: Path) -> dict[str, Any]:
        probe = probe_host_features()["hardware_key_custody"]
        assert probe["claim"] is False
        assert probe["status"] in {"UNAVAILABLE", "AVAILABLE_UNVALIDATED"}
        return probe

    def _systemd_profiles_static_hardening(self, cluster: HostIsolatedServiceCluster | None, d: Path) -> dict[str, Any]:
        output = Path(d) / "systemd-profile-check.json"
        completed = subprocess.run(
            ["python", "tools/check_systemd_profiles.py", "--directory", "deploy/systemd", "--output", str(output)],
            cwd=self.root,
            text=True,
            capture_output=True,
            timeout=30,
        )
        if completed.returncode != 0:
            raise AssertionError(completed.stderr or completed.stdout)
        result = json.loads(output.read_text(encoding="utf-8"))
        assert result["status"] == "PASS"
        assert result["runtime_activation_claim"] is False
        return result

    def _same_host_not_a3a4(self, cluster: HostIsolatedServiceCluster, d: Path) -> dict[str, Any]:
        topology = cluster.topology()
        assert topology["failure_domain"] == "DISTINCT_UID_SAME_KERNEL_ADMIN"
        assert topology["a3a4_claim"] is False
        health = cluster.health()
        assert health["anchor"]["external_a3a4_claim"] is False
        assert health["witness"]["external_immutability_claim"] is False
        return {"failure_domain": topology["failure_domain"], "a3a4_claim": False}

    def _anchor_chain_tamper_detection(self, cluster: HostIsolatedServiceCluster, d: Path) -> dict[str, Any]:
        self._append_witness(cluster, "m3-anchor-tamper")
        cluster.stop_service("anchor")
        db = cluster.database_path("anchor")
        conn = sqlite3.connect(db)
        try:
            conn.execute("DROP TRIGGER anchor_record_no_update")
            conn.execute("UPDATE anchor_records SET witness_record_hash=? WHERE sequence=0", ("0" * 64,))
            conn.commit()
        finally:
            conn.close()
        cluster.start_service("anchor", allow_degraded=True)
        health = cluster.client("anchor", "inspector").call("__health__")
        assert health["status"] == "FAILED"
        return {"tamper_detected": True, "status": health["status"]}

    def _anchor_signature_public_verification(self, cluster: HostIsolatedServiceCluster, d: Path) -> dict[str, Any]:
        receipt = self._append_witness(cluster, "m3-anchor-public-verify")["anchor_receipt"]
        public = load_ed25519_public(Path(cluster.service_key_specs["anchor"]["public"]))
        ed25519_verify(public, {"anchor_hash": receipt["anchor_hash"]}, receipt["anchor_signature"])
        return {"anchor_hash": receipt["anchor_hash"], "public_verification": True}
