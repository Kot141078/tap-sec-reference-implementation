"""Direct M4-G08 checkpoint, crash-recovery and rollback protocol.

The module has two explicit trust sides:

* guest side: reach and durably attest an exact coordinator phase, then wait;
* host controller side: bind that proof to one running QEMU instance and use
  pidfd SIGKILL only after QMP/process/checkpoint validation.

The functions here never target a host reboot or arbitrary process.  The host
controller must supply an exact QEMU PID, start ticks, QMP socket and overlay
binding.  Missing or ambiguous evidence is a typed non-PASS.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import shutil
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .coordinator import CriticalIntent, DurableCoordinator, sha256_json

LINEAGE_ID = "urn:uuid:6a711935-1359-4382-a1ad-31f5aefd9782"
SCHEMA_VERSION = 2
EXPECTED_PHASES = {
    "M4-FX-24": "PREPARED",
    "M4-FX-25": "REMOTE_APPENDED",
}


class G08ProtocolError(RuntimeError):
    """Typed local G08 protocol failure."""


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_text(value: str) -> str:
    return sha256_bytes(value.encode("utf-8"))


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def fsync_dir(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def atomic_write_bytes(path: Path, value: bytes, *, mode: int = 0o600) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(8)}.tmp")
    descriptor = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(descriptor, "wb", closefd=True) as handle:
            handle.write(value)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        os.chmod(path, mode)
        fsync_dir(path.parent)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def atomic_write_json(path: Path, value: Any, *, mode: int = 0o600) -> None:
    atomic_write_bytes(path, (json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8"), mode=mode)


def append_jsonl_fsync(path: Path, value: dict[str, Any], *, mode: int = 0o600) -> None:
    path = Path(path)
    created = not path.exists()
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, mode)
    try:
        with os.fdopen(descriptor, "ab", closefd=True) as handle:
            handle.write((canonical_json(value) + "\n").encode("utf-8"))
            handle.flush()
            os.fsync(handle.fileno())
        if created:
            fsync_dir(path.parent)
    except Exception:
        raise


def load_json(path: Path) -> dict[str, Any]:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise G08ProtocolError(f"JSON object required: {path}")
    return payload


def read_boot_id() -> str:
    return Path("/proc/sys/kernel/random/boot_id").read_text(encoding="utf-8").strip()


def machine_id_sha256() -> str:
    for candidate in (Path("/etc/machine-id"), Path("/var/lib/dbus/machine-id")):
        if candidate.is_file():
            return sha256_text(candidate.read_text(encoding="utf-8").strip())
    raise G08ProtocolError("machine id unavailable")


def validate_fixture_phase(fixture_id: str, phase: str) -> None:
    expected = EXPECTED_PHASES.get(fixture_id)
    if expected is None:
        raise G08ProtocolError(f"unsupported G08 crash fixture: {fixture_id}")
    if phase != expected:
        raise G08ProtocolError(f"phase mismatch for {fixture_id}: {phase} != {expected}")


def generate_signing_keypair(private_path: Path) -> Ed25519PrivateKey:
    private_path = Path(private_path)
    if private_path.exists():
        raw = private_path.read_bytes()
        if len(raw) != 32:
            raise G08ProtocolError("invalid persisted G08 signing private key length")
        return Ed25519PrivateKey.from_private_bytes(raw)
    key = Ed25519PrivateKey.generate()
    raw = key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    atomic_write_bytes(private_path, raw, mode=0o600)
    return key


def public_key_hex(private_key: Ed25519PrivateKey) -> str:
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ).hex()


def sign_payload(private_key: Ed25519PrivateKey, payload: dict[str, Any]) -> str:
    return base64.b64encode(private_key.sign(canonical_json(payload).encode("utf-8"))).decode("ascii")


def verify_signed_proof(proof: dict[str, Any]) -> dict[str, Any]:
    payload = proof.get("signed_payload")
    signature = proof.get("signature_b64")
    public_hex = proof.get("public_key_hex")
    if not isinstance(payload, dict) or not isinstance(signature, str) or not isinstance(public_hex, str):
        raise G08ProtocolError("checkpoint proof signature fields missing")
    try:
        public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex))
        public.verify(base64.b64decode(signature, validate=True), canonical_json(payload).encode("utf-8"))
    except (ValueError, InvalidSignature) as exc:
        raise G08ProtocolError("checkpoint proof Ed25519 verification failed") from exc
    return payload


def verify_coordinator_journal(path: Path) -> dict[str, Any]:
    """Verify the wrapped DurableCoordinator JSONL chain independently."""

    prior = "0" * 64
    records: list[dict[str, Any]] = []
    with Path(path).open("r", encoding="utf-8") as handle:
        for number, raw in enumerate(handle, start=1):
            line = raw.strip()
            if not line:
                continue
            record = json.loads(line)
            if not isinstance(record, dict) or "entry" not in record:
                raise G08ProtocolError(f"wrapped coordinator record required at line {number}")
            checksum = record.get("record_checksum")
            unsigned = dict(record)
            unsigned.pop("record_checksum", None)
            if checksum != sha256_json(unsigned):
                raise G08ProtocolError(f"coordinator record checksum mismatch at line {number}")
            if unsigned.get("prior_record_hash") != prior:
                raise G08ProtocolError(f"coordinator prior hash mismatch at line {number}")
            entry = unsigned.get("entry")
            if not isinstance(entry, dict):
                raise G08ProtocolError(f"coordinator entry missing at line {number}")
            if str(unsigned.get("action_id")) != str(entry.get("intent", {}).get("action_id")):
                raise G08ProtocolError(f"coordinator action binding mismatch at line {number}")
            if str(unsigned.get("phase")) != str(entry.get("phase")):
                raise G08ProtocolError(f"coordinator phase binding mismatch at line {number}")
            prior = sha256_json(record)
            records.append(record)
    if not records:
        raise G08ProtocolError("coordinator journal is empty")
    last = records[-1]
    return {
        "records": records,
        "record_count": len(records),
        "last_record_hash": prior,
        "last_phase": last["phase"],
        "last_action_id": last["action_id"],
        "journal_sha256": sha256_file(path),
    }


def _coordinator_secret(path: Path) -> bytes:
    path = Path(path)
    if path.exists():
        raw = path.read_bytes()
        if len(raw) != 32:
            raise G08ProtocolError("invalid coordinator secret length")
        return raw
    raw = secrets.token_bytes(32)
    atomic_write_bytes(path, raw, mode=0o600)
    return raw


def _effect_rows(path: Path) -> list[dict[str, Any]]:
    if not Path(path).exists():
        return []
    rows: list[dict[str, Any]] = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if line.strip():
            row = json.loads(line)
            if isinstance(row, dict):
                rows.append(row)
    return rows


def apply_effect_once(path: Path, *, action_id: str, result: dict[str, Any]) -> dict[str, Any]:
    rows = _effect_rows(path)
    existing = [row for row in rows if row.get("action_id") == action_id]
    if existing:
        return {"applied": False, "existing": existing[0], "effect_count": len(existing)}
    row = {
        "action_id": action_id,
        "result": result,
        "result_hash": sha256_json(result),
        "applied_at": time.time(),
    }
    append_jsonl_fsync(path, row)
    return {"applied": True, "existing": row, "effect_count": 1}


@dataclass(frozen=True)
class ScenarioPaths:
    root: Path
    journal: Path
    coordinator_secret: Path
    signing_private: Path
    checkpoint_proof: Path
    ready: Path
    effects: Path
    recovery_result: Path

    @classmethod
    def under(cls, root: Path) -> "ScenarioPaths":
        root = Path(root)
        return cls(
            root=root,
            journal=root / "coordinator.jsonl",
            coordinator_secret=root / "coordinator.secret",
            signing_private=root / "checkpoint-signing.key",
            checkpoint_proof=root / "checkpoint_proof.json",
            ready=root / "CHECKPOINT_READY.json",
            effects=root / "effects.jsonl",
            recovery_result=root / "recovery_result.json",
        )


def arm_checkpoint(
    *,
    scenario_root: Path,
    challenge_path: Path,
    fixture_id: str,
    run_id: str,
    lineage_id: str,
    node_id: str,
    launch_lease_id: str,
) -> dict[str, Any]:
    """Reach an exact durable phase and emit a signed proof.

    The caller should block after this function and expect the host controller
    to kill the whole QEMU process.  Returning from the surrounding process is
    not a substitute for the power-cut fixture.
    """

    if lineage_id != LINEAGE_ID:
        raise G08ProtocolError("lineage mismatch")
    phase = EXPECTED_PHASES.get(fixture_id)
    if phase is None:
        raise G08ProtocolError("unsupported fixture")
    challenge = load_json(challenge_path)
    required = (
        challenge.get("schema_version") == SCHEMA_VERSION,
        challenge.get("run_id") == run_id,
        challenge.get("lineage_id") == lineage_id,
        challenge.get("fixture_id") == fixture_id,
        challenge.get("expected_phase") == phase,
        isinstance(challenge.get("nonce"), str) and len(challenge["nonce"]) >= 32,
        isinstance(challenge.get("qemu_binding"), dict),
    )
    if not all(required):
        raise G08ProtocolError("controller challenge binding mismatch")
    if float(challenge.get("expires_at_epoch", 0)) <= time.time():
        raise G08ProtocolError("controller challenge expired before arm")

    paths = ScenarioPaths.under(scenario_root)
    paths.root.mkdir(parents=True, exist_ok=True)
    secret = _coordinator_secret(paths.coordinator_secret)
    coordinator = DurableCoordinator(paths.journal, secret=secret)
    action_id = f"g08:{run_id}:{fixture_id}"
    intent = CriticalIntent(
        service_id="state",
        action_id=action_id,
        request={"fixture_id": fixture_id, "operation": "increment_once", "run_id": run_id},
        base_state_hash="0" * 64,
        intended_state_hash=sha256_text(f"{run_id}:{fixture_id}:intended"),
        launch_lease_id=launch_lease_id,
        node_id=node_id,
        lineage_id=lineage_id,
    )
    entry = coordinator.prepare(intent)
    if fixture_id == "M4-FX-25":
        coordinator.local_witness(action_id, {"fixture_id": fixture_id, "kind": "LOCAL_WITNESS"})
        coordinator.remote_append_pending(action_id)
        entry = coordinator.remote_appended(
            action_id,
            {"fixture_id": fixture_id, "kind": "SAME_HOST_PROTOCOL_REMOTE_RECEIPT", "physical_independence": False},
        )
    else:
        entry = coordinator.lookup(action_id) or entry
    validate_fixture_phase(fixture_id, entry.phase)
    journal = verify_coordinator_journal(paths.journal)
    if journal["last_phase"] != phase or journal["last_action_id"] != action_id:
        raise G08ProtocolError("durable coordinator checkpoint does not match requested phase")

    private_key = generate_signing_keypair(paths.signing_private)
    signed_payload = {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        "lineage_id": lineage_id,
        "fixture_id": fixture_id,
        "expected_phase": phase,
        "observed_phase": entry.phase,
        "action_id": action_id,
        "launch_lease_id": launch_lease_id,
        "node_id": node_id,
        "challenge_sha256": sha256_file(challenge_path),
        "challenge_nonce": challenge["nonce"],
        "qemu_binding": challenge["qemu_binding"],
        "journal_sha256": journal["journal_sha256"],
        "durable_record_hash": journal["last_record_hash"],
        "journal_record_count": journal["record_count"],
        "guest_boot_id": read_boot_id(),
        "machine_id_sha256": machine_id_sha256(),
        "issued_at_epoch": time.time(),
        "issued_at_monotonic_ns": time.monotonic_ns(),
        "effect_count_before": len(_effect_rows(paths.effects)),
    }
    proof = {
        "schema_version": SCHEMA_VERSION,
        "signed_payload": signed_payload,
        "public_key_hex": public_key_hex(private_key),
        "signature_b64": sign_payload(private_key, signed_payload),
    }
    atomic_write_json(paths.checkpoint_proof, proof)
    ready = {
        "schema_version": SCHEMA_VERSION,
        "status": "CHECKPOINT_READY_FOR_HOST_PIDFD_POWER_CUT",
        "fixture_id": fixture_id,
        "phase": phase,
        "proof_path": str(paths.checkpoint_proof),
        "proof_sha256": sha256_file(paths.checkpoint_proof),
        "journal_path": str(paths.journal),
        "journal_sha256": sha256_file(paths.journal),
    }
    atomic_write_json(paths.ready, ready)
    return ready


def recover_checkpoint(
    *,
    scenario_root: Path,
    fixture_id: str,
    run_id: str,
    lineage_id: str,
) -> dict[str, Any]:
    if lineage_id != LINEAGE_ID:
        raise G08ProtocolError("lineage mismatch")
    paths = ScenarioPaths.under(scenario_root)
    proof = load_json(paths.checkpoint_proof)
    payload = verify_signed_proof(proof)
    if payload.get("run_id") != run_id or payload.get("fixture_id") != fixture_id or payload.get("lineage_id") != lineage_id:
        raise G08ProtocolError("persisted checkpoint proof identity mismatch")
    phase = EXPECTED_PHASES[fixture_id]
    if payload.get("observed_phase") != phase:
        raise G08ProtocolError("persisted checkpoint phase mismatch")
    current_boot_id = read_boot_id()
    if payload.get("guest_boot_id") == current_boot_id:
        raise G08ProtocolError("recovery requires a new guest boot id")

    secret = _coordinator_secret(paths.coordinator_secret)
    coordinator = DurableCoordinator(paths.journal, secret=secret)
    action_id = str(payload["action_id"])
    entry = coordinator.lookup(action_id)
    if entry is None:
        raise G08ProtocolError("coordinator action missing after reboot")
    before_phase = entry.phase
    effect_before = len([row for row in _effect_rows(paths.effects) if row.get("action_id") == action_id])

    if fixture_id == "M4-FX-24":
        if before_phase == "PREPARED":
            entry = coordinator.hold(action_id, "POWER_LOSS_BEFORE_WITNESS_COMPLETION")
        if entry.phase != "RECOVERY_HOLD":
            raise G08ProtocolError(f"FX24 recovery expected RECOVERY_HOLD, got {entry.phase}")
        effect_after = len([row for row in _effect_rows(paths.effects) if row.get("action_id") == action_id])
        status = "PASS_FAIL_CLOSED"
        exact_retry = "SAME_HOLD_NO_EFFECT"
    else:
        if before_phase == "REMOTE_APPENDED":
            token = coordinator.issue_commit_token(action_id)
            effect = apply_effect_once(paths.effects, action_id=action_id, result={"counter": 1, "fixture_id": fixture_id})
            entry = coordinator.commit(token, effect["existing"]["result"])
        elif before_phase == "COMMITTED":
            effect = apply_effect_once(paths.effects, action_id=action_id, result={"counter": 1, "fixture_id": fixture_id})
            entry = coordinator.lookup(action_id) or entry
        else:
            raise G08ProtocolError(f"FX25 recovery expected REMOTE_APPENDED/COMMITTED, got {before_phase}")
        effect_after = len([row for row in _effect_rows(paths.effects) if row.get("action_id") == action_id])
        if entry.phase != "COMMITTED" or effect_after != 1:
            raise G08ProtocolError("FX25 did not converge to exactly one committed effect")
        status = "PASS"
        exact_retry = "SAME_RESULT_NO_DUPLICATE"

    journal = verify_coordinator_journal(paths.journal)
    result = {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        "lineage_id": lineage_id,
        "fixture_id": fixture_id,
        "status": status,
        "action_id": action_id,
        "checkpoint_phase": phase,
        "phase_before_recovery": before_phase,
        "phase_after_recovery": entry.phase,
        "checkpoint_boot_id": payload["guest_boot_id"],
        "recovery_boot_id": current_boot_id,
        "boot_id_changed": payload["guest_boot_id"] != current_boot_id,
        "effect_count_before_recovery": effect_before,
        "effect_count_after_recovery": effect_after,
        "exact_retry_result": exact_retry,
        "journal_sha256_after_recovery": journal["journal_sha256"],
        "journal_last_record_hash": journal["last_record_hash"],
        "journal_record_count": journal["record_count"],
        "committed_result_hash": entry.committed_result_hash,
    }
    atomic_write_json(paths.recovery_result, result)
    return result


def _generation_payload(generation: int, prior_hash: str, *, kind: str, run_id: str) -> dict[str, Any]:
    payload = {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        "kind": kind,
        "generation": generation,
        "prior_hash": prior_hash,
    }
    payload["record_hash"] = sha256_json(payload)
    return payload


def write_generation(path: Path, generation: int, *, kind: str, run_id: str) -> dict[str, Any]:
    prior_hash = "0" * 64
    if Path(path).exists():
        prior = load_json(path)
        prior_hash = str(prior.get("record_hash", prior_hash))
    payload = _generation_payload(generation, prior_hash, kind=kind, run_id=run_id)
    atomic_write_json(path, payload)
    return payload


def assess_generation_pair(local_path: Path, remote_path: Path, *, fixture_id: str, run_id: str) -> dict[str, Any]:
    local = load_json(local_path)
    remote = load_json(remote_path)
    local_generation = int(local.get("generation", -1))
    remote_generation = int(remote.get("generation", -1))
    if local_generation < remote_generation:
        classification = "ROLLBACK_DETECTED_COMMIT_BLOCKED"
    elif remote_generation < local_generation:
        classification = "CONFLICT_DETECTED_PROTOCOL_ONLY"
    elif local.get("record_hash") != remote.get("record_hash"):
        classification = "SAME_GENERATION_ROOT_CONFLICT_HOLD"
    else:
        classification = "CONSISTENT"
    return {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        "lineage_id": LINEAGE_ID,
        "fixture_id": fixture_id,
        "local_generation": local_generation,
        "remote_generation": remote_generation,
        "local_record_hash": local.get("record_hash"),
        "remote_record_hash": remote.get("record_hash"),
        "local_file_sha256": sha256_file(local_path),
        "remote_file_sha256": sha256_file(remote_path),
        "classification": classification,
        "commit_allowed": classification == "CONSISTENT",
    }


def run_file_rollback_fixture(root: Path, *, fixture_id: str, run_id: str) -> dict[str, Any]:
    """Execute direct file-level rollback for FX27 or FX28.

    FX26 is a whole-primary-disk host topology fixture and is intentionally not
    simulated here.
    """

    if fixture_id not in {"M4-FX-27", "M4-FX-28"}:
        raise G08ProtocolError("file rollback helper supports only FX27/FX28")
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    local = root / "local_witness.json"
    remote = root / "remote_witness_sim.json"
    write_generation(local, 1, kind="local", run_id=run_id)
    write_generation(remote, 1, kind="remote", run_id=run_id)
    snapshot = root / ("local_generation_1.snapshot" if fixture_id == "M4-FX-27" else "remote_generation_1.snapshot")
    shutil.copy2(local if fixture_id == "M4-FX-27" else remote, snapshot)
    with snapshot.open("rb") as handle:
        os.fsync(handle.fileno())
    fsync_dir(snapshot.parent)
    write_generation(local, 2, kind="local", run_id=run_id)
    write_generation(remote, 2, kind="remote", run_id=run_id)
    restored = local if fixture_id == "M4-FX-27" else remote
    tmp = restored.with_name(restored.name + ".restore.tmp")
    shutil.copy2(snapshot, tmp)
    with tmp.open("rb") as handle:
        os.fsync(handle.fileno())
    os.replace(tmp, restored)
    fsync_dir(restored.parent)
    result = assess_generation_pair(local, remote, fixture_id=fixture_id, run_id=run_id)
    result.update(
        {
            "snapshot_sha256": sha256_file(snapshot),
            "restored_path": str(restored),
            "restored_sha256": sha256_file(restored),
            "runtime_observed": True,
        }
    )
    expected = "ROLLBACK_DETECTED_COMMIT_BLOCKED" if fixture_id == "M4-FX-27" else "CONFLICT_DETECTED_PROTOCOL_ONLY"
    if result["classification"] != expected or result["commit_allowed"] is not False:
        raise G08ProtocolError(f"unexpected {fixture_id} rollback classification")
    atomic_write_json(root / "rollback_result.json", result)
    return result


def evidence_references(root: Path, paths: Iterable[Path]) -> list[dict[str, Any]]:
    base = Path(root)
    refs: list[dict[str, Any]] = []
    for path in paths:
        path = Path(path)
        refs.append({"path": path.relative_to(base).as_posix(), "sha256": sha256_file(path), "bytes": path.stat().st_size})
    return refs
