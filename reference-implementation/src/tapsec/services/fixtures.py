from __future__ import annotations

import json
import os
import stat
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

import yaml
from jsonschema import Draft202012Validator

from ..errors import IPCAuthenticationError, IPCError, IPCUnavailable, KeyCustodyError
from ..ipc.client import IPCClient
from ..ipc.cluster import ServiceCluster
from ..ipc.crypto import ed25519_verify, load_ed25519_public
from .config import ServiceConfig


class M2FixtureRunner:
    """One-cluster executable M2 process-boundary fixture tranche."""

    def __init__(self, root: Path):
        self.root = root.resolve()
        schema = json.loads((self.root / "schemas/m2-process-fixture.schema.json").read_text())
        self.validator = Draft202012Validator(schema)
        self.scenarios: dict[str, Callable[[ServiceCluster, Path], dict[str, Any]]] = {
            "process_topology_isolation": self._process_topology_isolation,
            "private_key_and_socket_modes": self._private_key_and_socket_modes,
            "ipc_mac_tamper_rejection": self._ipc_mac_tamper_rejection,
            "ipc_replay_guard": self._ipc_replay_guard,
            "ipc_exact_retry_idempotency": self._ipc_exact_retry_idempotency,
            "response_authentication": self._response_authentication,
            "cstate_restart_persistence": self._cstate_restart_persistence,
            "witness_outage_closes_state_gate": self._witness_outage_closes_state_gate,
            "state_crash_after_witness_hold": self._state_crash_after_witness_hold,
            "runtime_self_grant_denied": self._runtime_self_grant_denied,
            "authority_restart_revocation": self._authority_restart_revocation,
            "emergency_restriction_restart": self._emergency_restriction_restart,
            "typed_memory_admission_route": self._typed_memory_admission_route,
            "direct_memory_write_absent": self._direct_memory_write_absent,
            "memory_crash_after_witness_hold": self._memory_crash_after_witness_hold,
            "witness_crash_idempotent_recovery": self._witness_crash_idempotent_recovery,
            "optimistic_state_version_guard": self._optimistic_state_version_guard,
            "broad_key_permission_rejected": self._broad_key_permission_rejected,
            "regular_file_socket_refusal": self._regular_file_socket_refusal,
            "client_cannot_forge_service_response": self._client_cannot_forge_service_response,
            "process_only_not_a3a4": self._process_only_not_a3a4,
            "witness_record_public_verification": self._witness_record_public_verification,
        }

    @staticmethod
    def _authority() -> dict[str, Any]:
        return {
            "subject_id": "fixture-runtime",
            "task_id": "owned-m2-fixture",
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

    def run_directory(self, directory: Path) -> dict[str, Any]:
        fixtures = []
        for path in sorted(directory.glob("FX-*.yaml")):
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
            errors = sorted(self.validator.iter_errors(data), key=lambda e: list(e.path))
            fixtures.append((path, data, errors))
        results: list[dict[str, Any]] = []
        with tempfile.TemporaryDirectory(prefix="tapsec-m2-fixtures-") as td:
            cluster = ServiceCluster(Path(td) / "cluster", source_root=self.root, test_mode=True)
            cluster.start()
            try:
                for path, data, errors in fixtures:
                    started = datetime.now(timezone.utc).isoformat()
                    if errors:
                        result = {
                            "fixture_id": data.get("fixture_id", path.stem),
                            "title": data.get("title", path.stem),
                            "scenario": data.get("scenario"),
                            "status": "FAIL",
                            "expected_status": data.get("expected_status"),
                            "evidence": {},
                            "errors": [error.message for error in errors],
                        }
                    else:
                        try:
                            evidence = self.scenarios[data["scenario"]](cluster, Path(td))
                            status = "PASS"
                            failures: list[str] = []
                        except Exception as exc:
                            status = "FAIL"
                            evidence = {}
                            failures = [f"{type(exc).__name__}: {exc}"]
                        result = {
                            "fixture_id": data["fixture_id"],
                            "title": data["title"],
                            "scenario": data["scenario"],
                            "status": status,
                            "expected_status": data["expected_status"],
                            "scope": data["scope"],
                            "evidence": evidence,
                            "errors": failures,
                        }
                    result["started_at"] = started
                    result["completed_at"] = datetime.now(timezone.utc).isoformat()
                    results.append(result)
            finally:
                final_topology = cluster.topology()
                final_health = cluster.health()
                cluster.stop()
        passed = sum(row["status"] == row["expected_status"] for row in results)
        return {
            "status": "PASS" if passed == len(results) else "FAIL",
            "evidence_class": "E2_SYNTHETIC_MULTI_PROCESS_REFERENCE_EXECUTION",
            "fixture_count": len(results),
            "passed": passed,
            "failed": len(results) - passed,
            "results": results,
            "final_topology": final_topology,
            "final_health": final_health,
            "limitations": [
                "AF_UNIX and file-mode separation do not establish hostile-kernel resistance.",
                "HMAC keys are protected by local OS permissions, not TPM/HSM custody.",
                "The witness database is process-separated but not externally immutable or A3/A4 audited.",
                "All fixtures use synthetic data, local sockets and owned temporary infrastructure.",
            ],
        }

    def _process_topology_isolation(self, cluster: ServiceCluster, d: Path) -> dict[str, Any]:
        topology = cluster.topology()
        assert topology["distinct_pids"] == 4
        assert topology["distinct_databases"] == 4
        assert topology["transport"] == "AF_UNIX"
        return topology

    def _private_key_and_socket_modes(self, cluster: ServiceCluster, d: Path) -> dict[str, Any]:
        keys = list(cluster.private_key_dir.rglob("*.key"))
        assert keys and len({path.read_bytes() for path in keys}) == len(keys)
        assert stat.S_IMODE(cluster.key_dir.stat().st_mode) == 0o700
        assert all(stat.S_IMODE(path.stat().st_mode) == 0o600 for path in keys)
        assert all(stat.S_IMODE((cluster.runtime_dir / f"{service}.sock").stat().st_mode) == 0o600 for service in cluster.SERVICES)
        return {"key_count": len(keys), "pairwise_unique": True, "socket_mode": "0600"}

    def _ipc_mac_tamper_rejection(self, cluster: ServiceCluster, d: Path) -> dict[str, Any]:
        client = cluster.client("state", "runtime")
        request = client.build_request("get_state", {})
        tampered = request.model_copy(update={"method": "transition"})
        try:
            client.send_request(tampered)
        except IPCUnavailable:
            rejected = True
        else:
            rejected = False
        assert rejected
        return {"tampered_request_rejected": True}

    def _ipc_replay_guard(self, cluster: ServiceCluster, d: Path) -> dict[str, Any]:
        client = cluster.client("state", "runtime")
        first = client.build_request("get_state", {})
        client.send_request(first)
        replay = client.build_request("get_state", {}, sequence=first.sequence)
        try:
            client.send_request(replay)
        except IPCUnavailable:
            rejected = True
        else:
            rejected = False
        assert rejected
        return {"stale_sequence_rejected": True}

    def _ipc_exact_retry_idempotency(self, cluster: ServiceCluster, d: Path) -> dict[str, Any]:
        client = cluster.client("witness", "test-harness")
        request = client.build_request("append", {
            "idempotency_key": "m2-exact-retry",
            "event_type": "fixture",
            "subject": "fixture",
            "payload": {"case": "exact-retry"},
            "decision": "ACCEPT",
        })
        first = client.send_request(request)
        second = client.send_request(request)
        assert first.result == second.result
        return {"same_response": True, "record_hash": first.result["record_hash"]}

    def _response_authentication(self, cluster: ServiceCluster, d: Path) -> dict[str, Any]:
        client = cluster.client("state", "runtime")
        request = client.build_request("get_state", {})
        response = client.send_request(request)
        altered = response.model_copy(update={"request_hash": "0" * 64})
        try:
            altered.verify(client.service_public_key)
        except IPCAuthenticationError:
            detected = True
        else:
            detected = False
        assert detected
        return {"response_tamper_detected": True}

    def _cstate_restart_persistence(self, cluster: ServiceCluster, d: Path) -> dict[str, Any]:
        runtime = cluster.client("state", "runtime")
        result = runtime.call("transition", {
            "event": self._event("SNAPSHOT_RESTORED", witness_complete=True),
            "authority": self._authority(),
        })
        assert result["committed"]
        before = runtime.call("get_state")
        assert before["state"]["continuity"] == "UNRESOLVED"
        cluster.restart_service("state")
        after = cluster.client("state", "runtime").call("get_state")
        assert after["state"] == before["state"] and after["version"] == before["version"]
        return {"version": after["version"], "continuity": after["state"]["continuity"]}

    def _witness_outage_closes_state_gate(self, cluster: ServiceCluster, d: Path) -> dict[str, Any]:
        before = cluster.client("state", "runtime").call("get_state")
        cluster.stop_service("witness")
        result = cluster.client("state", "runtime").call("transition", {
            "event": self._event("BENIGN_OBSERVATION"),
            "authority": self._authority(),
        })
        assert result["status"] == "WITNESS_HOLD" and not result["committed"]
        cluster.start_service("witness")
        cluster.restart_service("state")
        owner = cluster.client("state", "owner")
        intent = [row for row in owner.call("list_intents") if row["status"] == "RECOVERY_HOLD"][-1]
        owner.call("resolve_intent", {"intent_id": intent["intent_id"], "action": "ABORT", "owner_approval_ref": "fixture-owner"})
        after = owner.call("get_state")
        assert after["version"] == before["version"] and not after["recovery_required"]
        return {"mutation_committed": False, "recovery_resolved": True}

    def _state_crash_after_witness_hold(self, cluster: ServiceCluster, d: Path) -> dict[str, Any]:
        before = cluster.client("state", "owner").call("get_state")
        test_client = cluster.client("state", "test-harness")
        try:
            test_client.call("transition", {
                "event": self._event("ANCHOR_CONFLICT", witness_complete=True),
                "authority": self._authority(),
                "_fault": "after_witness_before_commit",
            })
        except IPCUnavailable:
            pass
        else:
            raise AssertionError("expected state service process death")
        assert cluster.processes["state"].process.wait(timeout=5) == 93
        cluster.start_service("state")
        owner = cluster.client("state", "owner")
        current = owner.call("get_state")
        assert current["version"] == before["version"] and current["recovery_required"]
        intent = [row for row in owner.call("list_intents") if row["status"] == "RECOVERY_HOLD"][-1]
        owner.call("resolve_intent", {"intent_id": intent["intent_id"], "action": "ABORT", "owner_approval_ref": "fixture-owner"})
        return {"silent_commit": False, "intent_status": "ABORTED"}

    def _runtime_self_grant_denied(self, cluster: ServiceCluster, d: Path) -> dict[str, Any]:
        runtime = cluster.client("authority", "runtime")
        try:
            runtime.call("issue", {
                "grant_id": "m2-self-grant",
                "subject_id": "runtime",
                "task_id": "owned",
                "capabilities": ["write"],
                "resources": ["file:owned"],
                "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat(),
            })
        except IPCError as exc:
            assert "AuthorizationDenied" in str(exc)
            rejected = True
        else:
            rejected = False
        assert rejected
        return {"runtime_self_grant_rejected": True}

    def _authority_restart_revocation(self, cluster: ServiceCluster, d: Path) -> dict[str, Any]:
        owner = cluster.client("authority", "owner")
        runtime = cluster.client("authority", "runtime")
        owner.call("issue", {
            "grant_id": "m2-grant",
            "subject_id": "runtime",
            "task_id": "owned",
            "capabilities": ["read"],
            "resources": ["file:owned"],
            "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat(),
        })
        assert runtime.call("authorize", {"grant_id": "m2-grant", "capability": "read", "resource": "file:owned"})["authorized"]
        owner.call("revoke", {"grant_id": "m2-grant", "reason": "fixture"})
        cluster.restart_service("authority")
        allowed = cluster.client("authority", "runtime").call("authorize", {"grant_id": "m2-grant", "capability": "read", "resource": "file:owned"})["authorized"]
        assert not allowed
        return {"revocation_survived_restart": True}

    def _emergency_restriction_restart(self, cluster: ServiceCluster, d: Path) -> dict[str, Any]:
        owner = cluster.client("authority", "owner")
        owner.call("issue", {
            "grant_id": "m2-emergency-grant",
            "subject_id": "runtime",
            "task_id": "owned",
            "capabilities": ["read", "write"],
            "resources": ["file:owned"],
            "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat(),
        })
        cluster.client("authority", "emergency").call("apply_restriction", {
            "restriction_id": "m2-read-only",
            "action": "read_only",
            "scope": {"all": True},
            "reason": "fixture",
        })
        cluster.restart_service("authority")
        runtime = cluster.client("authority", "runtime")
        assert not runtime.call("authorize", {"grant_id": "m2-emergency-grant", "capability": "write", "resource": "file:owned"})["authorized"]
        assert runtime.call("authorize", {"grant_id": "m2-emergency-grant", "capability": "read", "resource": "file:owned"})["authorized"]
        return {"reduction_survived_restart": True}

    def _typed_memory_admission_route(self, cluster: ServiceCluster, d: Path) -> dict[str, Any]:
        runtime = cluster.client("memory", "runtime")
        verifier = cluster.client("memory", "verifier")
        owner = cluster.client("memory", "owner")
        runtime.call("stage_garage", {"object_id": "m2-o1", "content_hash": "a" * 64, "provenance_status": "UNKNOWN"})
        verifier.call("extract_feature", {"feature_id": "m2-f1", "garage_object_id": "m2-o1", "feature_class": "drift", "feature": {"raw_payload_present": False}})
        verifier.call("register_fixture", {"fixture_id": "m2-fx1", "source_feature_refs": ["m2-f1"], "passed": True, "owned_systems_only": True})
        verifier.call("prepare_candidate", {"candidate_id": "m2-c1", "feature_refs": ["m2-f1"], "fixture_refs": ["m2-fx1"], "provenance": "ADMISSIBLE", "rollback_ref": "b" * 64, "requested_scope": ["tool:A"], "quorum_votes": ["human", "independent-verifier"], "witness_complete": True})
        owner.call("commit_candidate", {"candidate_id": "m2-c1", "item_id": "m2-i1", "locus_scope": ["tool:A"], "response_profile": ["read_only"]})
        items = owner.call("list_items")
        assert any(row["item_id"] == "m2-i1" and row["status"] == "ACTIVE" for row in items)
        return {"route": ["garage", "feature", "fixture", "candidate", "item"], "active_item": "m2-i1"}

    def _direct_memory_write_absent(self, cluster: ServiceCluster, d: Path) -> dict[str, Any]:
        try:
            cluster.client("memory", "owner").call("direct_active_write", {"raw_payload": "forbidden"})
        except IPCError as exc:
            assert "AuthorizationDenied" in str(exc)
            rejected = True
        else:
            rejected = False
        assert rejected
        return {"direct_method_absent": True}

    def _memory_crash_after_witness_hold(self, cluster: ServiceCluster, d: Path) -> dict[str, Any]:
        verifier = cluster.client("memory", "verifier")
        runtime = cluster.client("memory", "runtime")
        runtime.call("stage_garage", {"object_id": "m2-o2", "content_hash": "c" * 64, "provenance_status": "UNKNOWN"})
        verifier.call("extract_feature", {"feature_id": "m2-f2", "garage_object_id": "m2-o2", "feature_class": "risk", "feature": {"raw_payload_present": False}})
        verifier.call("register_fixture", {"fixture_id": "m2-fx2", "source_feature_refs": ["m2-f2"], "passed": True, "owned_systems_only": True})
        verifier.call("prepare_candidate", {"candidate_id": "m2-c2", "feature_refs": ["m2-f2"], "fixture_refs": ["m2-fx2"], "provenance": "ADMISSIBLE", "rollback_ref": "d" * 64, "requested_scope": ["tool:B"], "quorum_votes": ["human", "independent-verifier"], "witness_complete": True})
        before = cluster.client("memory", "owner").call("list_items")
        try:
            cluster.client("memory", "test-harness").call("commit_candidate", {"candidate_id": "m2-c2", "item_id": "m2-crash-item", "locus_scope": ["tool:B"], "response_profile": ["read_only"], "_fault": "after_witness_before_commit"})
        except IPCUnavailable:
            pass
        else:
            raise AssertionError("expected memory service process death")
        assert cluster.processes["memory"].process.wait(timeout=5) == 97
        cluster.start_service("memory")
        owner = cluster.client("memory", "owner")
        assert owner.call("list_items") == before
        intent = [row for row in owner.call("list_intents") if row["status"] == "RECOVERY_HOLD"][-1]
        owner.call("resolve_intent", {"intent_id": intent["intent_id"], "owner_approval_ref": "fixture-owner"})
        return {"silent_memory_commit": False, "recovery_hold": True}

    def _witness_crash_idempotent_recovery(self, cluster: ServiceCluster, d: Path) -> dict[str, Any]:
        client = cluster.client("witness", "test-harness")
        request = client.build_request("append", {
            "idempotency_key": "m2-witness-crash",
            "event_type": "fixture",
            "subject": "fixture",
            "payload": {"crash": True},
            "decision": "ACCEPT",
            "_fault": "after_insert_before_response",
        })
        try:
            client.send_request(request)
        except IPCUnavailable:
            pass
        else:
            raise AssertionError("expected witness service process death")
        assert cluster.processes["witness"].process.wait(timeout=5) == 91
        cluster.start_service("witness")
        lookup = cluster.client("witness", "inspector").call("lookup", {"idempotency_key": "m2-witness-crash"})
        assert lookup["found"]
        retry = client.send_request(request)
        assert retry.status == "OK"
        assert cluster.client("witness", "inspector").call("verify")["valid"]
        return {"record_survived": True, "retry_reexecuted": False}

    def _optimistic_state_version_guard(self, cluster: ServiceCluster, d: Path) -> dict[str, Any]:
        slow = cluster.client("state", "test-harness")
        fast = cluster.client("state", "owner")
        results: dict[str, Any] = {}

        def run_slow() -> None:
            results["slow"] = slow.call("transition", {
                "event": self._event("SNAPSHOT_RESTORED", witness_complete=True),
                "authority": self._authority(),
                "_delay_after_witness_ms": 350,
            })

        thread = threading.Thread(target=run_slow)
        thread.start()
        time.sleep(0.12)
        results["fast"] = fast.call("transition", {
            "event": self._event("ANCHOR_CONFLICT", witness_complete=True),
            "authority": self._authority(),
        })
        thread.join(timeout=3)
        statuses = {results["slow"]["status"], results["fast"]["status"]}
        assert statuses == {"COMMITTED", "CONFLICT_HOLD"}
        intent = [row for row in fast.call("list_intents") if row["status"] == "RECOVERY_HOLD" or row["status"] == "CONFLICT_HOLD"][-1]
        if intent["status"] == "CONFLICT_HOLD":
            cluster.restart_service("state")
            fast = cluster.client("state", "owner")
            intent = [row for row in fast.call("list_intents") if row["status"] == "RECOVERY_HOLD"][-1]
        fast.call("resolve_intent", {"intent_id": intent["intent_id"], "action": "ABORT", "owner_approval_ref": "fixture-owner"})
        return {"statuses": sorted(statuses), "lost_update": False}

    def _broad_key_permission_rejected(self, cluster: ServiceCluster, d: Path) -> dict[str, Any]:
        spec = cluster.client_specs[("state", "runtime")]
        key = Path(spec["key_path"])
        os.chmod(key, 0o644)
        try:
            IPCClient(
                service="state",
                socket_path=spec["socket_path"],
                client_id=spec["client_id"],
                role=spec["role"],
                key_path=key,
                service_public_key_path=spec["service_public_key_path"],
                sequence_path=spec["sequence_path"],
            )
        except KeyCustodyError:
            rejected = True
        else:
            rejected = False
        finally:
            os.chmod(key, 0o600)
        assert rejected
        return {"broad_key_mode_rejected": True}

    def _client_cannot_forge_service_response(self, cluster: ServiceCluster, d: Path) -> dict[str, Any]:
        client = cluster.client("state", "runtime")
        request = client.build_request("get_state", {})
        response = client.send_request(request)
        forged = response.sign(client.key)
        try:
            forged.verify(client.service_public_key)
        except IPCAuthenticationError:
            rejected = True
        else:
            rejected = False
        assert rejected
        return {
            "client_request_key_cannot_sign_service_receipt": True,
            "request_authentication": "Ed25519 client signature",
            "response_authentication": "Ed25519 service signature",
        }

    def _process_only_not_a3a4(self, cluster: ServiceCluster, d: Path) -> dict[str, Any]:
        topology = cluster.topology()
        assert topology["isolation_profile"] == "PROCESS_ONLY_SAME_OS_ACCOUNT"
        return {
            "isolation_profile": topology["isolation_profile"],
            "a3_claim": False,
            "a4_claim": False,
            "external_audit_required": True,
        }

    def _witness_record_public_verification(self, cluster: ServiceCluster, d: Path) -> dict[str, Any]:
        receipt = cluster.client("witness", "owner").call("append", {
            "idempotency_key": "m2-public-record-verification",
            "event_type": "fixture",
            "subject": "fixture",
            "payload": {"public_verification": True},
            "decision": "ACCEPT",
        })
        public_path = Path(cluster.configs["witness"].witness_record_public_key_path or "")
        ed25519_verify(
            load_ed25519_public(public_path),
            {"record_hash": receipt["record_hash"]},
            receipt["record_signature"],
        )
        return {
            "public_verification": True,
            "record_hash": receipt["record_hash"],
            "public_key_path": str(public_path),
        }

    def _regular_file_socket_refusal(self, cluster: ServiceCluster, d: Path) -> dict[str, Any]:
        isolated = ServiceCluster(d / "socket-refusal", source_root=self.root, test_mode=True)
        path = isolated.runtime_dir / "witness.sock"
        path.write_text("not a socket", encoding="utf-8")
        try:
            isolated.start_service("witness", timeout=3)
        except RuntimeError as exc:
            assert "non-socket" in str(exc)
            rejected = True
        else:
            rejected = False
        finally:
            isolated.stop()
        assert rejected
        return {"regular_file_not_replaced": True}
