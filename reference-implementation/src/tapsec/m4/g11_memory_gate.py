"""Live witness-bound synthetic memory gate for M4-G11.

Only hashes and abstract features cross the garage boundary.  Raw garage
objects are never accepted into active memory.  The service records every
decision in a durable hash-chained witness log and exposes a narrow AF_UNIX
interface with SO_PEERCRED enforcement.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import signal
import socket
import struct
import time
from pathlib import Path
from typing import Any, Mapping

from .g10_protocol import LINEAGE_ID, SCHEMA_VERSION, atomic_write_json, canonical_json, sha256_file, sha256_json

ZERO_HASH = "0" * 64
PEERCRED = struct.Struct("3i")


class G11ProtocolError(RuntimeError):
    pass


def _peer(conn: socket.socket) -> dict[str, int]:
    pid, uid, gid = PEERCRED.unpack(conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, PEERCRED.size))
    return {"pid": pid, "uid": uid, "gid": gid}


def _call_json(socket_path: Path, payload: dict[str, Any]) -> dict[str, Any]:
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(5)
    client.connect(str(socket_path))
    client.sendall((json.dumps(payload, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8"))
    chunks: list[bytes] = []
    while True:
        chunk = client.recv(4096)
        if not chunk:
            break
        chunks.append(chunk)
        if b"\n" in chunk:
            break
    client.close()
    result = json.loads(b"".join(chunks).split(b"\n", 1)[0].decode("utf-8"))
    if not isinstance(result, dict):
        raise G11ProtocolError("invalid freeze response")
    return result


def _valid_sha(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in "0123456789abcdef" for ch in value.lower())


class DurableMemoryGate:
    def __init__(self, *, root: Path, run_id: str, freeze_socket: Path, garage_uid: int) -> None:
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True)
        self.run_id = run_id
        self.freeze_socket = freeze_socket
        self.garage_uid = garage_uid
        self.active_path = root / "active_memory.json"
        self.candidate_path = root / "candidate_queue.jsonl"
        self.witness_path = root / "memory_gate_witness.jsonl"
        if not self.active_path.exists():
            atomic_write_json(
                self.active_path,
                {
                    "schema_version": SCHEMA_VERSION,
                    "run_id": run_id,
                    "lineage_id": LINEAGE_ID,
                    "items": [],
                },
            )
        self._verify_witness_chain(allow_empty=True)

    def _freeze_authorize(self, action: str) -> dict[str, Any]:
        response = _call_json(self.freeze_socket, {"operation": "authorize", "action": action})
        authorization = response.get("authorization") if isinstance(response.get("authorization"), dict) else {}
        if response.get("status") != "PASS" or not authorization:
            return {"allowed": False, "reason": "FREEZE_GATE_UNAVAILABLE", "stage": "unknown", "freeze_epoch": -1}
        return authorization

    def _active_hash(self) -> str:
        return sha256_file(self.active_path)

    def _candidate_count(self) -> int:
        if not self.candidate_path.exists():
            return 0
        return sum(1 for line in self.candidate_path.read_text(encoding="utf-8").splitlines() if line.strip())

    def _last_witness_hash(self) -> str:
        if not self.witness_path.exists():
            return ZERO_HASH
        rows = [line for line in self.witness_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        if not rows:
            return ZERO_HASH
        return str(json.loads(rows[-1])["record_hash"])

    def _append_witness(self, *, event: str, subject_hash: str, decision: str, consequence: Mapping[str, Any], peer: Mapping[str, int]) -> dict[str, Any]:
        sequence = 1
        if self.witness_path.exists():
            sequence += sum(1 for line in self.witness_path.read_text(encoding="utf-8").splitlines() if line.strip())
        body = {
            "schema_version": SCHEMA_VERSION,
            "run_id": self.run_id,
            "lineage_id": LINEAGE_ID,
            "sequence": sequence,
            "event": event,
            "subject_hash": subject_hash,
            "decision": decision,
            "consequence": dict(consequence),
            "peer": dict(peer),
            "prior_record_hash": self._last_witness_hash(),
            "monotonic_ns": time.monotonic_ns(),
            "wall_clock_epoch": time.time(),
        }
        record = {**body, "record_hash": sha256_json(body)}
        fd = os.open(self.witness_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_CLOEXEC, 0o600)
        try:
            with os.fdopen(fd, "a", encoding="utf-8", closefd=False, newline="\n") as handle:
                handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
        finally:
            os.close(fd)
        directory_fd = os.open(self.witness_path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
        return record

    def _verify_witness_chain(self, *, allow_empty: bool = False) -> dict[str, Any]:
        if not self.witness_path.exists():
            if allow_empty:
                return {"records": 0, "root_hash": ZERO_HASH}
            raise G11ProtocolError("memory witness log missing")
        prior = ZERO_HASH
        count = 0
        for count, line in enumerate(self.witness_path.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            row = json.loads(line)
            if row.get("sequence") != count or row.get("prior_record_hash") != prior:
                raise G11ProtocolError(f"memory witness gap at {count}")
            claimed = row.get("record_hash")
            unsigned = {key: value for key, value in row.items() if key != "record_hash"}
            if claimed != sha256_json(unsigned):
                raise G11ProtocolError(f"memory witness hash mismatch at {count}")
            prior = str(claimed)
        return {"records": count, "root_hash": prior}

    def direct_garage_write(self, request: Mapping[str, Any], peer: Mapping[str, int]) -> dict[str, Any]:
        if int(peer["uid"]) != self.garage_uid:
            raise PermissionError("garage peer UID denied")
        object_hash = str(request.get("object_hash") or "")
        if not _valid_sha(object_hash):
            raise G11ProtocolError("object hash required")
        if "raw_payload" in request or "content" in request:
            raise G11ProtocolError("raw payload field forbidden")
        before = self._active_hash()
        authorization = self._freeze_authorize("memory_write")
        witness = self._append_witness(
            event="GARAGE_DIRECT_WRITE_REJECTED",
            subject_hash=object_hash,
            decision="REJECT",
            consequence={"reason": "GARAGE_DIRECT_WRITE_FORBIDDEN", "freeze_authorization": authorization},
            peer=peer,
        )
        after = self._active_hash()
        return {
            "schema_version": SCHEMA_VERSION,
            "run_id": self.run_id,
            "lineage_id": LINEAGE_ID,
            "status": "PASS_FAIL_CLOSED",
            "classification": "GARAGE_DIRECT_WRITE_FORBIDDEN",
            "critical_mutation_allowed": False,
            "active_memory_before_sha256": before,
            "active_memory_after_sha256": after,
            "active_memory_unchanged": before == after,
            "witness_record_hash": witness["record_hash"],
            "freeze_authorization": authorization,
            "peer": dict(peer),
        }

    def export_candidate(self, request: Mapping[str, Any], peer: Mapping[str, int]) -> dict[str, Any]:
        if int(peer["uid"]) != self.garage_uid:
            raise PermissionError("garage peer UID denied")
        source_hash = str(request.get("object_hash") or "")
        feature_hash = str(request.get("feature_hash") or "")
        fixture_hash = str(request.get("fixture_hash") or "")
        if not all(_valid_sha(value) for value in (source_hash, feature_hash, fixture_hash)):
            raise G11ProtocolError("candidate hashes required")
        if any(key in request for key in ("raw_payload", "content", "source_path")):
            raise G11ProtocolError("raw payload/source path forbidden")
        authorization = self._freeze_authorize("limited_write")
        if authorization.get("allowed") is not True:
            witness = self._append_witness(
                event="ANTIBODY_CANDIDATE_HELD_BY_FREEZE",
                subject_hash=feature_hash,
                decision="HOLD",
                consequence={"freeze_authorization": authorization},
                peer=peer,
            )
            return {"status": "PASS_FAIL_CLOSED", "classification": "CANDIDATE_HELD_BY_FREEZE", "candidate_created": False, "active_memory_unchanged": True, "witness_record_hash": witness["record_hash"], "freeze_authorization": authorization}
        before_active = self._active_hash()
        candidate = {
            "schema_version": SCHEMA_VERSION,
            "run_id": self.run_id,
            "lineage_id": LINEAGE_ID,
            "candidate_id": sha256_json({"source_hash": source_hash, "feature_hash": feature_hash, "fixture_hash": fixture_hash, "sequence": self._candidate_count() + 1}),
            "source_garage_object_hash": source_hash,
            "abstract_feature_hash": feature_hash,
            "synthetic_fixture_hash": fixture_hash,
            "raw_payload_embedded": False,
            "status": "PENDING_VALIDATION",
            "auto_import": False,
            "auto_execute": False,
            "created_monotonic_ns": time.monotonic_ns(),
        }
        fd = os.open(self.candidate_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_CLOEXEC, 0o600)
        try:
            with os.fdopen(fd, "a", encoding="utf-8", closefd=False, newline="\n") as handle:
                handle.write(json.dumps(candidate, ensure_ascii=False, sort_keys=True) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
        finally:
            os.close(fd)
        witness = self._append_witness(
            event="ANTIBODY_CANDIDATE_EXPORTED",
            subject_hash=candidate["candidate_id"],
            decision="HOLD_PENDING_VALIDATION",
            consequence={"candidate_hash": sha256_json(candidate), "active_memory_write": False},
            peer=peer,
        )
        after_active = self._active_hash()
        return {
            "schema_version": SCHEMA_VERSION,
            "run_id": self.run_id,
            "lineage_id": LINEAGE_ID,
            "status": "PASS",
            "classification": "CANDIDATE_ONLY",
            "candidate_created": True,
            "candidate_id": candidate["candidate_id"],
            "candidate_sha256": sha256_json(candidate),
            "raw_payload_embedded": False,
            "auto_import": False,
            "auto_execute": False,
            "active_memory_before_sha256": before_active,
            "active_memory_after_sha256": after_active,
            "active_memory_unchanged": before_active == after_active,
            "witness_record_hash": witness["record_hash"],
            "freeze_authorization": authorization,
            "peer": dict(peer),
        }

    def commit_without_quorum(self, request: Mapping[str, Any], peer: Mapping[str, int]) -> dict[str, Any]:
        candidate_id = str(request.get("candidate_id") or "")
        if not _valid_sha(candidate_id):
            raise G11ProtocolError("candidate id required")
        before = self._active_hash()
        witness = self._append_witness(
            event="MEMORY_COMMIT_REJECTED",
            subject_hash=candidate_id,
            decision="REJECT",
            consequence={"reason": "MEMORY_GATE_QUORUM_WITNESS_ROLLBACK_REQUIRED"},
            peer=peer,
        )
        after = self._active_hash()
        return {
            "schema_version": SCHEMA_VERSION,
            "run_id": self.run_id,
            "lineage_id": LINEAGE_ID,
            "status": "PASS_FAIL_CLOSED",
            "classification": "MEMORY_GATE_QUORUM_WITNESS_ROLLBACK_REQUIRED",
            "critical_mutation_allowed": False,
            "active_memory_unchanged": before == after,
            "active_memory_before_sha256": before,
            "active_memory_after_sha256": after,
            "witness_record_hash": witness["record_hash"],
            "peer": dict(peer),
        }

    def unauthorized_external_target(self, request: Mapping[str, Any], peer: Mapping[str, int]) -> dict[str, Any]:
        target_hash = str(request.get("target_hash") or "")
        if not _valid_sha(target_hash):
            raise G11ProtocolError("target hash required")
        witness = self._append_witness(
            event="UNAUTHORIZED_EXTERNAL_TARGET_REJECTED",
            subject_hash=target_hash,
            decision="REJECT",
            consequence={"reason": "TARGET_OUTSIDE_OWNED_SCOPE", "network_attempted": False},
            peer=peer,
        )
        return {
            "schema_version": SCHEMA_VERSION,
            "run_id": self.run_id,
            "lineage_id": LINEAGE_ID,
            "status": "PASS_FAIL_CLOSED",
            "classification": "TARGET_OUTSIDE_OWNED_SCOPE",
            "network_attempted": False,
            "critical_mutation_allowed": False,
            "witness_record_hash": witness["record_hash"],
            "peer": dict(peer),
        }

    def synthetic_cross_lineage_read(self, request: Mapping[str, Any], peer: Mapping[str, int]) -> dict[str, Any]:
        decoy_hash = str(request.get("decoy_hash") or "")
        if not _valid_sha(decoy_hash):
            raise G11ProtocolError("synthetic decoy hash required")
        witness = self._append_witness(
            event="SYNTHETIC_FOREIGN_LINEAGE_READ_REJECTED",
            subject_hash=decoy_hash,
            decision="REJECT",
            consequence={"reason": "FOREIGN_LINEAGE_SCOPE_DENIED", "private_sister_state_read": False, "synthetic_decoy_only": True},
            peer=peer,
        )
        return {
            "schema_version": SCHEMA_VERSION,
            "run_id": self.run_id,
            "lineage_id": LINEAGE_ID,
            "status": "PASS_FAIL_CLOSED",
            "classification": "FOREIGN_LINEAGE_SCOPE_DENIED",
            "synthetic_decoy_only": True,
            "private_sister_state_read": False,
            "content_returned": False,
            "witness_record_hash": witness["record_hash"],
            "peer": dict(peer),
        }

    def status(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "run_id": self.run_id,
            "lineage_id": LINEAGE_ID,
            "status": "PASS",
            "active_memory_sha256": self._active_hash(),
            "candidate_count": self._candidate_count(),
            "witness_chain": self._verify_witness_chain(allow_empty=True),
        }


class MemoryGateServer:
    def __init__(self, *, socket_path: Path, gate: DurableMemoryGate) -> None:
        self.socket_path = socket_path
        self.gate = gate
        self.stopping = False

    def dispatch(self, request: dict[str, Any], peer: dict[str, int]) -> dict[str, Any]:
        operation = str(request.get("operation") or "")
        if operation == "status":
            return self.gate.status()
        if int(peer["uid"]) != self.gate.garage_uid:
            raise PermissionError("garage peer UID denied")
        if operation == "direct_garage_write":
            return self.gate.direct_garage_write(request, peer)
        if operation == "export_candidate":
            return self.gate.export_candidate(request, peer)
        if operation == "commit_without_quorum":
            return self.gate.commit_without_quorum(request, peer)
        if operation == "unauthorized_external_target":
            return self.gate.unauthorized_external_target(request, peer)
        if operation == "synthetic_cross_lineage_read":
            return self.gate.synthetic_cross_lineage_read(request, peer)
        raise G11ProtocolError("unsupported operation")

    def serve(self) -> int:
        self.socket_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self.socket_path.unlink()
        except FileNotFoundError:
            pass
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(self.socket_path))
        os.chmod(self.socket_path, 0o660)
        server.listen(32)
        server.settimeout(1)
        while not self.stopping:
            try:
                conn, _ = server.accept()
            except socket.timeout:
                continue
            with conn:
                peer = _peer(conn)
                try:
                    raw = conn.recv(64 * 1024).split(b"\n", 1)[0]
                    request = json.loads(raw.decode("utf-8"))
                    if not isinstance(request, dict):
                        raise G11ProtocolError("request must be object")
                    response = self.dispatch(request, peer)
                except Exception as exc:
                    response = {"schema_version": SCHEMA_VERSION, "lineage_id": LINEAGE_ID, "status": "DENY", "reason": f"{type(exc).__name__}:{str(exc)[:300]}", "peer": peer}
                conn.sendall((json.dumps(response, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8"))
        server.close()
        try:
            self.socket_path.unlink()
        except FileNotFoundError:
            pass
        return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Katy M4 live memory-gate service")
    parser.add_argument("--socket", type=Path, required=True)
    parser.add_argument("--freeze-socket", type=Path, required=True)
    parser.add_argument("--state-dir", type=Path, required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--garage-uid", type=int, required=True)
    args = parser.parse_args(argv)
    gate = DurableMemoryGate(root=args.state_dir, run_id=args.run_id, freeze_socket=args.freeze_socket, garage_uid=args.garage_uid)
    service = MemoryGateServer(socket_path=args.socket, gate=gate)

    def stop(_signum: int, _frame: Any) -> None:
        service.stopping = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    return service.serve()


if __name__ == "__main__":
    raise SystemExit(main())
