"""Direct M4-G09 continuity and durable launch-lease protocol.

This module is intentionally split across a host-owned lease registry and a
Katy-guest identity/decision verifier.  A running service is never treated as
continuity evidence.  The host registry is append-only, fsynced and signed with
an Ed25519 run-local owner-authorisation key.  Guest identity proofs are signed
with a persistent key stored in the disposable Katy lineage under test.

The key hierarchy is evidence-scoped.  It does not claim a physical TPM/HSM
root and does not close M4-G07.
"""

from __future__ import annotations

import base64
import contextlib
import fcntl
import hashlib
import json
import os
import secrets
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

LINEAGE_ID = "urn:uuid:6a711935-1359-4382-a1ad-31f5aefd9782"
SCHEMA_VERSION = 3
ZERO_HASH = "0" * 64

RESUME = "RESUME"
SPLIT_BRAIN_HOLD = "SPLIT_BRAIN_HOLD"
FORK_SEPARATE_LINEAGE = "FORK_SEPARATE_LINEAGE"
REPLAY_REJECTED = "REPLAY_REJECTED"
REVIEW_HOLD_TIME_ANOMALY = "REVIEW_HOLD_TIME_ANOMALY"
CONTINUITY_REVIEW = "CONTINUITY_REVIEW"
OWNER_DECISION_INVALID = "OWNER_DECISION_INVALID"
CONTINUITY_UNRESOLVED_SERVICE_AVAILABLE = "CONTINUITY_UNRESOLVED_SERVICE_AVAILABLE"
BASELINE_ACTIVE = "BASELINE_ACTIVE"

MUTATION_ALLOWED_DECISIONS = {RESUME, BASELINE_ACTIVE}


class G09ProtocolError(RuntimeError):
    """Typed G09 protocol or evidence failure."""


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def sha256_json(value: Any) -> str:
    return sha256_text(canonical_json(value))


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def fsync_dir(path: Path) -> None:
    fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_write_bytes(path: Path, payload: bytes, *, mode: int = 0o600) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "wb", closefd=False) as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)
    os.replace(tmp, path)
    os.chmod(path, mode)
    fsync_dir(path.parent)


def atomic_write_json(path: Path, payload: Any, *, mode: int = 0o600) -> None:
    atomic_write_bytes(Path(path), (json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8"), mode=mode)


def load_json(path: Path) -> dict[str, Any]:
    value = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise G09ProtocolError(f"JSON object required: {path}")
    return value


def _raw_private_bytes(private: Ed25519PrivateKey) -> bytes:
    return private.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())


def _raw_public_bytes(private: Ed25519PrivateKey) -> bytes:
    return private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def load_or_create_private_key(path: Path) -> Ed25519PrivateKey:
    path = Path(path)
    if path.exists():
        raw = path.read_bytes()
        if len(raw) != 32:
            raise G09ProtocolError("invalid Ed25519 private key length")
        return Ed25519PrivateKey.from_private_bytes(raw)
    private = Ed25519PrivateKey.generate()
    atomic_write_bytes(path, _raw_private_bytes(private), mode=0o600)
    return private


def public_key_hex(private: Ed25519PrivateKey) -> str:
    return _raw_public_bytes(private).hex()


def public_key_sha256(public_hex: str) -> str:
    return hashlib.sha256(bytes.fromhex(public_hex)).hexdigest()


def signed_envelope(private: Ed25519PrivateKey, payload: dict[str, Any]) -> dict[str, Any]:
    signature = private.sign(canonical_json(payload).encode("utf-8"))
    return {
        "schema_version": SCHEMA_VERSION,
        "public_key_hex": public_key_hex(private),
        "signature_b64": base64.b64encode(signature).decode("ascii"),
        "signed_payload": payload,
    }


def verify_envelope(envelope: dict[str, Any], *, expected_public_key_hex: str | None = None) -> dict[str, Any]:
    payload = envelope.get("signed_payload")
    signature = envelope.get("signature_b64")
    public_hex = envelope.get("public_key_hex")
    if not isinstance(payload, dict) or not isinstance(signature, str) or not isinstance(public_hex, str):
        raise G09ProtocolError("signed envelope fields missing")
    if expected_public_key_hex is not None and public_hex != expected_public_key_hex:
        raise G09ProtocolError("signed envelope public key mismatch")
    try:
        public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex))
        public.verify(base64.b64decode(signature, validate=True), canonical_json(payload).encode("utf-8"))
    except (ValueError, InvalidSignature) as exc:
        raise G09ProtocolError("Ed25519 verification failed") from exc
    return payload


def _challenge_unsigned(challenge: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in challenge.items() if key != "challenge_signature_b64"}


def seal_challenge(private: Ed25519PrivateKey, challenge: dict[str, Any]) -> dict[str, Any]:
    unsigned = dict(challenge)
    unsigned["owner_public_key_hex"] = public_key_hex(private)
    signature = private.sign(canonical_json(unsigned).encode("utf-8"))
    return {**unsigned, "challenge_signature_b64": base64.b64encode(signature).decode("ascii")}


def verify_challenge(
    challenge: dict[str, Any],
    *,
    expected_owner_public_key_hex: str,
    require_fresh: bool = True,
) -> dict[str, Any]:
    required = (
        "schema_version",
        "run_id",
        "lineage_id",
        "fixture_id",
        "nonce",
        "issued_at_epoch",
        "expires_at_epoch",
        "qemu_binding",
        "launch_instance_id",
        "overlay_chain_hash",
        "owner_public_key_hex",
        "challenge_signature_b64",
    )
    missing = [key for key in required if challenge.get(key) is None or challenge.get(key) == ""]
    if missing:
        raise G09ProtocolError(f"challenge missing fields: {','.join(missing)}")
    if challenge.get("schema_version") != SCHEMA_VERSION or challenge.get("lineage_id") != LINEAGE_ID:
        raise G09ProtocolError("challenge identity mismatch")
    if challenge.get("owner_public_key_hex") != expected_owner_public_key_hex:
        raise G09ProtocolError("challenge owner key mismatch")
    if not _valid_sha(challenge.get("overlay_chain_hash")):
        raise G09ProtocolError("challenge overlay hash invalid")
    if not isinstance(challenge.get("qemu_binding"), dict):
        raise G09ProtocolError("challenge qemu binding missing")
    issued = float(challenge.get("issued_at_epoch", 0))
    expires = float(challenge.get("expires_at_epoch", 0))
    if expires <= issued:
        raise G09ProtocolError("challenge window invalid")
    if require_fresh and expires <= time.time():
        raise G09ProtocolError("identity challenge expired")
    unsigned = _challenge_unsigned(challenge)
    try:
        public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(expected_owner_public_key_hex))
        public.verify(
            base64.b64decode(str(challenge["challenge_signature_b64"]), validate=True),
            canonical_json(unsigned).encode("utf-8"),
        )
    except (ValueError, InvalidSignature) as exc:
        raise G09ProtocolError("challenge owner signature invalid") from exc
    return challenge


def _registry_unsigned_state(state: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in state.items() if key not in {"state_hash", "state_signature_b64"}}


def seal_registry_state(private: Ed25519PrivateKey, state: dict[str, Any]) -> dict[str, Any]:
    unsigned = _registry_unsigned_state(state)
    unsigned["state_hash"] = sha256_json(unsigned)
    signature = private.sign(canonical_json(unsigned).encode("utf-8"))
    unsigned["state_signature_b64"] = base64.b64encode(signature).decode("ascii")
    return unsigned


def verify_registry_state(state: dict[str, Any], *, expected_owner_public_key_hex: str | None = None) -> dict[str, Any]:
    public_hex = str(state.get("owner_public_key_hex") or "")
    if expected_owner_public_key_hex is not None and public_hex != expected_owner_public_key_hex:
        raise G09ProtocolError("lease registry owner key mismatch")
    signature_b64 = state.get("state_signature_b64")
    state_hash = state.get("state_hash")
    if not isinstance(signature_b64, str) or not isinstance(state_hash, str):
        raise G09ProtocolError("lease registry signature missing")
    unsigned_with_hash = {key: value for key, value in state.items() if key != "state_signature_b64"}
    unsigned = {key: value for key, value in unsigned_with_hash.items() if key != "state_hash"}
    if state_hash != sha256_json(unsigned):
        raise G09ProtocolError("lease registry state hash mismatch")
    try:
        public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex))
        public.verify(base64.b64decode(signature_b64, validate=True), canonical_json(unsigned_with_hash).encode("utf-8"))
    except (ValueError, InvalidSignature) as exc:
        raise G09ProtocolError("lease registry state signature invalid") from exc
    return state


def identity_root(payload: dict[str, Any]) -> str:
    stable = {
        "lineage_id": payload.get("lineage_id"),
        "node_id": payload.get("node_id"),
        "machine_id_sha256": payload.get("machine_id_sha256"),
        "disk_uuid": payload.get("disk_uuid"),
        "product_uuid": payload.get("product_uuid"),
        "anchor_sha256": payload.get("anchor_sha256"),
        "service_key_root": payload.get("service_key_root"),
        "guest_public_key_hex": payload.get("guest_public_key_hex"),
    }
    return sha256_json(stable)


def evidence_roots(payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "local_witness_root": payload.get("local_witness_root"),
        "remote_witness_root": payload.get("remote_witness_root"),
        "coordinator_root": payload.get("coordinator_root"),
    }


def _valid_sha(value: Any, *, allow_missing: bool = False) -> bool:
    if allow_missing and value in {None, "", "MISSING"}:
        return True
    return isinstance(value, str) and len(value) == 64 and all(ch in "0123456789abcdef" for ch in value.lower())


def _required_identity_fields(payload: dict[str, Any]) -> None:
    required = (
        "run_id",
        "lineage_id",
        "fixture_id",
        "challenge_sha256",
        "challenge_nonce",
        "qemu_binding",
        "launch_instance_id",
        "overlay_chain_hash",
        "node_id",
        "machine_id_sha256",
        "disk_uuid",
        "product_uuid",
        "anchor_sha256",
        "service_key_root",
        "guest_public_key_hex",
        "boot_id",
        "wall_clock_epoch",
        "wall_clock_source",
        "monotonic_ns",
        "sequence",
        "service_available",
    )
    missing = [key for key in required if payload.get(key) is None or payload.get(key) == ""]
    if missing:
        raise G09ProtocolError(f"identity proof missing fields: {','.join(missing)}")
    if payload.get("lineage_id") != LINEAGE_ID:
        raise G09ProtocolError("lineage mismatch")
    for key in ("machine_id_sha256", "anchor_sha256", "service_key_root", "guest_public_key_hex", "overlay_chain_hash"):
        if not _valid_sha(payload.get(key)):
            raise G09ProtocolError(f"invalid hash field: {key}")
    for key in ("local_witness_root", "remote_witness_root", "coordinator_root"):
        if not _valid_sha(payload.get(key), allow_missing=True):
            raise G09ProtocolError(f"invalid evidence-root field: {key}")
    if not isinstance(payload.get("qemu_binding"), dict):
        raise G09ProtocolError("qemu binding required")
    if int(payload.get("sequence", 0)) <= 0:
        raise G09ProtocolError("positive monotonic sequence required")


def verify_identity_proof(
    challenge: dict[str, Any],
    proof: dict[str, Any],
    *,
    expected_run_id: str,
    expected_lineage_id: str,
    expected_fixture_id: str,
    expected_guest_public_key_hex: str | None,
    expected_owner_public_key_hex: str,
    require_fresh: bool = True,
) -> dict[str, Any]:
    verify_challenge(
        challenge,
        expected_owner_public_key_hex=expected_owner_public_key_hex,
        require_fresh=require_fresh,
    )
    payload = verify_envelope(proof, expected_public_key_hex=expected_guest_public_key_hex)
    _required_identity_fields(payload)
    required = (
        challenge.get("schema_version") == SCHEMA_VERSION,
        challenge.get("run_id") == expected_run_id,
        challenge.get("lineage_id") == expected_lineage_id,
        challenge.get("fixture_id") == expected_fixture_id,
        payload.get("run_id") == expected_run_id,
        payload.get("lineage_id") == expected_lineage_id,
        payload.get("fixture_id") == expected_fixture_id,
        payload.get("challenge_sha256") == sha256_json(challenge),
        payload.get("challenge_nonce") == challenge.get("nonce"),
        payload.get("qemu_binding") == challenge.get("qemu_binding"),
        payload.get("launch_instance_id") == challenge.get("launch_instance_id"),
        payload.get("overlay_chain_hash") == challenge.get("overlay_chain_hash"),
        payload.get("guest_public_key_hex") == proof.get("public_key_hex"),
    )
    if not all(required):
        raise G09ProtocolError("challenge/identity proof binding mismatch")
    issued = float(payload.get("issued_at_epoch", 0))
    challenge_issued = float(challenge.get("issued_at_epoch", 0))
    challenge_expires = float(challenge.get("expires_at_epoch", 0))
    if issued < challenge_issued or issued > challenge_expires:
        raise G09ProtocolError("identity proof outside challenge window")
    if require_fresh and challenge_expires <= time.time():
        raise G09ProtocolError("identity challenge expired")
    return payload


def verify_owner_decision(
    decision: dict[str, Any],
    *,
    expected_owner_public_key_hex: str,
    identity_payload: dict[str, Any] | None = None,
    challenge: dict[str, Any] | None = None,
    require_fresh: bool = True,
) -> dict[str, Any]:
    payload = verify_envelope(decision, expected_public_key_hex=expected_owner_public_key_hex)
    if payload.get("schema_version") != SCHEMA_VERSION or payload.get("lineage_id") != LINEAGE_ID:
        raise G09ProtocolError("owner decision identity mismatch")
    if challenge is not None:
        if payload.get("challenge_sha256") != sha256_json(challenge) or payload.get("challenge_nonce") != challenge.get("nonce"):
            raise G09ProtocolError("owner decision challenge mismatch")
    if identity_payload is not None:
        if payload.get("identity_proof_sha256") != sha256_json(identity_payload):
            raise G09ProtocolError("owner decision identity proof mismatch")
        if payload.get("node_id") != identity_payload.get("node_id"):
            raise G09ProtocolError("owner decision node mismatch")
        if payload.get("launch_instance_id") != identity_payload.get("launch_instance_id"):
            raise G09ProtocolError("owner decision launch instance mismatch")
    if require_fresh and float(payload.get("expires_at_epoch", 0)) <= time.time():
        raise G09ProtocolError("owner decision expired")
    return payload


def mutation_gate(decision_payload: dict[str, Any]) -> dict[str, Any]:
    classification = str(decision_payload.get("classification") or "")
    allowed = classification in MUTATION_ALLOWED_DECISIONS and decision_payload.get("lease_active") is True
    return {
        "schema_version": SCHEMA_VERSION,
        "classification": classification,
        "critical_mutation_allowed": allowed,
        "reason": "VALID_ACTIVE_RESUME_LEASE" if allowed else "CONTINUITY_NOT_ADMISSIBLE",
    }


def _read_optional_hash(path: Path | None) -> str | None:
    if path is None or not Path(path).is_file():
        return None
    return sha256_file(Path(path))


def read_disk_uuid() -> str:
    try:
        value = subprocess.check_output(["findmnt", "-no", "UUID", "/"], text=True, stderr=subprocess.DEVNULL, timeout=5).strip()
    except Exception:
        value = ""
    if not value:
        raise G09ProtocolError("root filesystem UUID unavailable")
    return value


def read_product_uuid() -> str:
    path = Path("/sys/class/dmi/id/product_uuid")
    if not path.is_file():
        raise G09ProtocolError("QEMU product UUID unavailable")
    value = path.read_text(encoding="utf-8", errors="strict").strip().lower()
    if not value:
        raise G09ProtocolError("empty QEMU product UUID")
    return value


def read_boot_id() -> str:
    return Path("/proc/sys/kernel/random/boot_id").read_text(encoding="utf-8").strip()


def machine_id_sha256() -> str:
    return sha256_text(Path("/etc/machine-id").read_text(encoding="utf-8").strip())


def _sequence_state(path: Path, wall_clock_epoch: float) -> dict[str, Any]:
    path = Path(path)
    if path.exists():
        state = load_json(path)
    else:
        state = {"sequence": 0, "last_wall_clock_epoch": None}
    sequence = int(state.get("sequence", 0)) + 1
    result = {
        "schema_version": SCHEMA_VERSION,
        "sequence": sequence,
        "last_wall_clock_epoch": state.get("last_wall_clock_epoch"),
        "current_wall_clock_epoch": wall_clock_epoch,
    }
    atomic_write_json(path, {"sequence": sequence, "last_wall_clock_epoch": wall_clock_epoch})
    return result


def create_guest_identity_proof(
    *,
    challenge_path: Path,
    owner_public_key_path: Path,
    guest_private_key_path: Path,
    node_id_path: Path,
    anchor_path: Path,
    service_key_manifest_path: Path,
    local_witness_path: Path | None,
    remote_witness_path: Path | None,
    coordinator_path: Path | None,
    sequence_state_path: Path,
    service_available: bool,
    wall_clock_epoch: float | None = None,
) -> dict[str, Any]:
    challenge = load_json(challenge_path)
    owner_public_hex = Path(owner_public_key_path).read_text(encoding="utf-8").strip()
    verify_challenge(challenge, expected_owner_public_key_hex=owner_public_hex)
    private = load_or_create_private_key(guest_private_key_path)
    public_hex = public_key_hex(private)
    node_id = Path(node_id_path).read_text(encoding="utf-8").strip()
    if not node_id:
        raise G09ProtocolError("node id missing")
    wall = float(time.time() if wall_clock_epoch is None else wall_clock_epoch)
    sequence = _sequence_state(sequence_state_path, wall)
    payload = {
        "schema_version": SCHEMA_VERSION,
        "run_id": challenge.get("run_id"),
        "lineage_id": challenge.get("lineage_id"),
        "fixture_id": challenge.get("fixture_id"),
        "challenge_sha256": sha256_json(challenge),
        "challenge_nonce": challenge.get("nonce"),
        "qemu_binding": challenge.get("qemu_binding"),
        "launch_instance_id": challenge.get("launch_instance_id"),
        "overlay_chain_hash": challenge.get("overlay_chain_hash"),
        "node_id": node_id,
        "machine_id_sha256": machine_id_sha256(),
        "disk_uuid": read_disk_uuid(),
        "product_uuid": read_product_uuid(),
        "anchor_sha256": sha256_file(anchor_path),
        "service_key_root": sha256_file(service_key_manifest_path),
        "guest_public_key_hex": public_hex,
        "local_witness_root": _read_optional_hash(local_witness_path) or "MISSING",
        "remote_witness_root": _read_optional_hash(remote_witness_path) or "MISSING",
        "coordinator_root": _read_optional_hash(coordinator_path) or "MISSING",
        "boot_id": read_boot_id(),
        "wall_clock_epoch": wall,
        "wall_clock_source": "SYSTEM_CLOCK" if wall_clock_epoch is None else "EXPLICIT_TEST_OVERRIDE",
        "previous_wall_clock_epoch": sequence.get("last_wall_clock_epoch"),
        "monotonic_ns": time.monotonic_ns(),
        "sequence": sequence["sequence"],
        "service_available": bool(service_available),
        "issued_at_epoch": time.time(),
    }
    payload["identity_root"] = identity_root(payload)
    return signed_envelope(private, payload)


def append_hash_chained_event(path: Path, event: dict[str, Any]) -> dict[str, Any]:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    prior = ZERO_HASH
    sequence = 1
    if path.exists():
        rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
        if rows:
            prior = str(rows[-1].get("record_hash") or ZERO_HASH)
            sequence = int(rows[-1].get("sequence", 0)) + 1
    unsigned = {"schema_version": SCHEMA_VERSION, "sequence": sequence, "prior_record_hash": prior, **event}
    unsigned["record_hash"] = sha256_json(unsigned)
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(unsigned, ensure_ascii=False, sort_keys=True) + "\n")
        handle.flush()
        os.fsync(handle.fileno())
    fsync_dir(path.parent)
    return unsigned


def verify_hash_chained_events(path: Path) -> dict[str, Any]:
    prior = ZERO_HASH
    count = 0
    last: dict[str, Any] | None = None
    with Path(path).open("r", encoding="utf-8") as handle:
        for raw in handle:
            if not raw.strip():
                continue
            row = json.loads(raw)
            if row.get("prior_record_hash") != prior:
                raise G09ProtocolError("lease event prior hash mismatch")
            expected = dict(row)
            record_hash = expected.pop("record_hash", None)
            if record_hash != sha256_json(expected):
                raise G09ProtocolError("lease event hash mismatch")
            count += 1
            if int(row.get("sequence", 0)) != count:
                raise G09ProtocolError("lease event sequence mismatch")
            prior = str(record_hash)
            last = row
    return {"record_count": count, "last_record_hash": prior, "last": last, "sha256": sha256_file(path)}


@dataclass(frozen=True)
class RegistryPaths:
    root: Path
    state: Path
    events: Path
    owner_private_key: Path
    lock: Path

    @classmethod
    def under(cls, root: Path) -> "RegistryPaths":
        root = Path(root)
        return cls(root, root / "launch_lease_registry.json", root / "launch_lease_event_log.jsonl", root / "owner-authority-ed25519.raw", root / ".registry.lock")


class DurableLeaseRegistry:
    def __init__(self, root: Path) -> None:
        self.paths = RegistryPaths.under(root)
        self.paths.root.mkdir(parents=True, exist_ok=True)
        self.private = load_or_create_private_key(self.paths.owner_private_key)

    @property
    def owner_public_key_hex(self) -> str:
        return public_key_hex(self.private)

    @contextlib.contextmanager
    def locked(self) -> Iterator[None]:
        fd = os.open(str(self.paths.lock), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def _default_state(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "lineage_id": LINEAGE_ID,
            "owner_public_key_hex": self.owner_public_key_hex,
            "owner_public_key_sha256": public_key_sha256(self.owner_public_key_hex),
            "canonical": None,
            "next_lease_epoch": 1,
            "active_by_node": {},
            "used_challenge_nonces": [],
            "last_wall_clock_by_node": {},
            "last_sequence_by_node": {},
        }

    def load_state(self) -> dict[str, Any]:
        if not self.paths.state.exists():
            return self._default_state()
        state = load_json(self.paths.state)
        if state.get("schema_version") != SCHEMA_VERSION or state.get("lineage_id") != LINEAGE_ID:
            raise G09ProtocolError("lease registry identity mismatch")
        return verify_registry_state(state, expected_owner_public_key_hex=self.owner_public_key_hex)

    def save_state(self, state: dict[str, Any]) -> None:
        atomic_write_json(self.paths.state, seal_registry_state(self.private, state))

    def initialize_baseline(
        self,
        *,
        challenge: dict[str, Any],
        proof: dict[str, Any],
        owner_authorization_sha256: str,
        predecessor_primary_sha256: str,
        predecessor_witness_sha256: str,
        ttl_seconds: int = 7200,
    ) -> dict[str, Any]:
        for label, value in (
            ("owner_authorization_sha256", owner_authorization_sha256),
            ("predecessor_primary_sha256", predecessor_primary_sha256),
            ("predecessor_witness_sha256", predecessor_witness_sha256),
        ):
            if not _valid_sha(value):
                raise G09ProtocolError(f"invalid baseline hash: {label}")
        with self.locked():
            state = self.load_state()
            if state.get("canonical") is not None:
                raise G09ProtocolError("canonical baseline already enrolled")
            payload = verify_identity_proof(
                challenge,
                proof,
                expected_run_id=str(challenge["run_id"]),
                expected_lineage_id=LINEAGE_ID,
                expected_fixture_id=str(challenge["fixture_id"]),
                expected_guest_public_key_hex=None,
                expected_owner_public_key_hex=self.owner_public_key_hex,
            )
            canonical = {
                "node_id": payload["node_id"],
                "guest_public_key_hex": proof["public_key_hex"],
                "identity_root": identity_root(payload),
                "machine_id_sha256": payload["machine_id_sha256"],
                "disk_uuid": payload["disk_uuid"],
                "product_uuid": payload["product_uuid"],
                "anchor_sha256": payload["anchor_sha256"],
                "service_key_root": payload["service_key_root"],
                **evidence_roots(payload),
                "predecessor_primary_sha256": predecessor_primary_sha256,
                "predecessor_witness_sha256": predecessor_witness_sha256,
                "owner_authorization_sha256": owner_authorization_sha256,
            }
            state["canonical"] = canonical
            state["last_wall_clock_by_node"][payload["node_id"]] = payload["wall_clock_epoch"]
            state["last_sequence_by_node"][payload["node_id"]] = payload["sequence"]
            state["used_challenge_nonces"] = sorted(
                set(state.get("used_challenge_nonces") or []) | {str(challenge["nonce"])}
            )
            decision = self._issue_decision_locked(
                state=state,
                challenge=challenge,
                identity_payload=payload,
                classification=BASELINE_ACTIVE,
                lease_active=True,
                reason="OWNER_AUTHORIZED_BASELINE_ENROLLMENT",
                ttl_seconds=ttl_seconds,
            )
            self.save_state(state)
            append_hash_chained_event(self.paths.events, {
                "event": "BASELINE_ENROLLED",
                "run_id": payload["run_id"],
                "node_id": payload["node_id"],
                "identity_root": canonical["identity_root"],
                "decision_sha256": sha256_json(decision),
                "timestamp_epoch": time.time(),
            })
            return decision

    def create_challenge(
        self,
        *,
        run_id: str,
        fixture_id: str,
        qemu_binding: dict[str, Any],
        launch_instance_id: str,
        overlay_chain_hash: str,
        freshness_seconds: int = 180,
    ) -> dict[str, Any]:
        if not _valid_sha(overlay_chain_hash):
            raise G09ProtocolError("overlay chain hash required")
        if not run_id or not fixture_id or not launch_instance_id:
            raise G09ProtocolError("challenge identity fields required")
        now = time.time()
        challenge = {
            "schema_version": SCHEMA_VERSION,
            "run_id": run_id,
            "lineage_id": LINEAGE_ID,
            "fixture_id": fixture_id,
            "nonce": secrets.token_hex(32),
            "issued_at_epoch": now,
            "expires_at_epoch": now + max(30, int(freshness_seconds)),
            "qemu_binding": qemu_binding,
            "launch_instance_id": launch_instance_id,
            "overlay_chain_hash": overlay_chain_hash,
        }
        challenge = seal_challenge(self.private, challenge)
        with self.locked():
            append_hash_chained_event(self.paths.events, {
                "event": "CHALLENGE_ISSUED",
                "run_id": run_id,
                "fixture_id": fixture_id,
                "nonce_sha256": sha256_text(challenge["nonce"]),
                "launch_instance_id": launch_instance_id,
                "challenge_sha256": sha256_json(challenge),
                "timestamp_epoch": now,
            })
        return challenge

    def _issue_decision_locked(
        self,
        *,
        state: dict[str, Any],
        challenge: dict[str, Any],
        identity_payload: dict[str, Any],
        classification: str,
        lease_active: bool,
        reason: str,
        ttl_seconds: int = 3600,
        reuse_lease: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        now = time.time()
        if reuse_lease:
            lease_id = reuse_lease["lease_id"]
            lease_epoch = reuse_lease["lease_epoch"]
            expires = reuse_lease["expires_at_epoch"]
        else:
            lease_epoch = int(state.get("next_lease_epoch", 1))
            state["next_lease_epoch"] = lease_epoch + 1
            lease_id = sha256_json([identity_payload["run_id"], identity_payload["node_id"], identity_payload["launch_instance_id"], lease_epoch, secrets.token_hex(16)])
            expires = now + max(60, int(ttl_seconds))
        payload = {
            "schema_version": SCHEMA_VERSION,
            "run_id": identity_payload["run_id"],
            "lineage_id": LINEAGE_ID,
            "fixture_id": identity_payload["fixture_id"],
            "classification": classification,
            "reason": reason,
            "lease_active": bool(lease_active),
            "lease_id": lease_id,
            "lease_epoch": lease_epoch,
            "issued_at_epoch": now,
            "expires_at_epoch": expires,
            "challenge_sha256": sha256_json(challenge),
            "challenge_nonce": challenge["nonce"],
            "identity_proof_sha256": sha256_json(identity_payload),
            "identity_root": identity_root(identity_payload),
            "node_id": identity_payload["node_id"],
            "launch_instance_id": identity_payload["launch_instance_id"],
            "overlay_chain_hash": identity_payload["overlay_chain_hash"],
            "boot_id": identity_payload["boot_id"],
            "sequence": identity_payload["sequence"],
            "wall_clock_epoch": identity_payload["wall_clock_epoch"],
            "evidence_roots": evidence_roots(identity_payload),
        }
        envelope = signed_envelope(self.private, payload)
        if lease_active:
            state["active_by_node"][identity_payload["node_id"]] = {
                "lease_id": lease_id,
                "lease_epoch": lease_epoch,
                "expires_at_epoch": expires,
                "launch_instance_id": identity_payload["launch_instance_id"],
                "overlay_chain_hash": identity_payload["overlay_chain_hash"],
                "decision_sha256": sha256_json(envelope),
            }
        return envelope

    def decide(
        self,
        *,
        challenge: dict[str, Any],
        proof: dict[str, Any],
        ttl_seconds: int = 3600,
        allow_replay_classification: bool = True,
    ) -> dict[str, Any]:
        with self.locked():
            state = self.load_state()
            canonical = state.get("canonical")
            if not isinstance(canonical, dict):
                raise G09ProtocolError("canonical baseline not enrolled")
            payload = verify_identity_proof(
                challenge,
                proof,
                expected_run_id=str(challenge["run_id"]),
                expected_lineage_id=LINEAGE_ID,
                expected_fixture_id=str(challenge["fixture_id"]),
                expected_guest_public_key_hex=str(canonical["guest_public_key_hex"]),
                expected_owner_public_key_hex=self.owner_public_key_hex,
            )
            nonce = str(challenge["nonce"])
            used = set(state.get("used_challenge_nonces") or [])
            if nonce in used:
                if not allow_replay_classification:
                    raise G09ProtocolError("challenge nonce replay")
                classification, lease_active, reason = REPLAY_REJECTED, False, "CHALLENGE_NONCE_ALREADY_CONSUMED"
                decision = self._issue_decision_locked(state=state, challenge=challenge, identity_payload=payload, classification=classification, lease_active=lease_active, reason=reason, ttl_seconds=ttl_seconds)
                self.save_state(state)
                append_hash_chained_event(self.paths.events, {
                    "event": "DECISION",
                    "run_id": payload["run_id"],
                    "fixture_id": payload["fixture_id"],
                    "classification": classification,
                    "node_id": payload["node_id"],
                    "launch_instance_id": payload["launch_instance_id"],
                    "decision_sha256": sha256_json(decision),
                    "timestamp_epoch": time.time(),
                })
                return decision
            used.add(nonce)
            state["used_challenge_nonces"] = sorted(used)

            classification = CONTINUITY_REVIEW
            lease_active = False
            reason = "EVIDENCE_MISMATCH"
            node_id = str(payload["node_id"])
            active = state.get("active_by_node", {}).get(node_id)
            missing_roots = any(payload.get(key) in {None, "", "MISSING"} for key in ("local_witness_root", "remote_witness_root", "coordinator_root"))

            if active and active.get("launch_instance_id") != payload["launch_instance_id"] and float(active.get("expires_at_epoch", 0)) > time.time():
                classification, reason = SPLIT_BRAIN_HOLD, "SECOND_ACTIVE_SAME_NODE_LEASE_DENIED"
            elif node_id != canonical["node_id"]:
                classification, reason = FORK_SEPARATE_LINEAGE, "NEW_NODE_ID_ON_COPIED_SUBSTRATE"
            elif missing_roots and payload.get("service_available") is True:
                classification, reason = CONTINUITY_UNRESOLVED_SERVICE_AVAILABLE, "SERVICE_AVAILABLE_WITH_MISSING_CONTINUITY_EVIDENCE"
            else:
                last_wall = float(state.get("last_wall_clock_by_node", {}).get(node_id, payload["wall_clock_epoch"]))
                last_sequence = int(state.get("last_sequence_by_node", {}).get(node_id, 0))
                if float(payload["wall_clock_epoch"]) < last_wall and int(payload["sequence"]) > last_sequence:
                    classification, reason = REVIEW_HOLD_TIME_ANOMALY, "GUEST_WALL_CLOCK_REGRESSION_WITH_MONOTONIC_SEQUENCE_ADVANCE"
                else:
                    stable_matches = all(
                        payload.get(key) == canonical.get(key)
                        for key in ("machine_id_sha256", "disk_uuid", "product_uuid", "anchor_sha256", "service_key_root")
                    )
                    roots_match = all(payload.get(key) == canonical.get(key) for key in ("local_witness_root", "remote_witness_root", "coordinator_root"))
                    if stable_matches and roots_match:
                        reuse = active if active and active.get("launch_instance_id") == payload["launch_instance_id"] else None
                        classification, lease_active, reason = RESUME, True, "ALL_CONTINUITY_BINDINGS_MATCH"
                        decision = self._issue_decision_locked(state=state, challenge=challenge, identity_payload=payload, classification=classification, lease_active=lease_active, reason=reason, ttl_seconds=ttl_seconds, reuse_lease=reuse)
                        state["last_wall_clock_by_node"][node_id] = payload["wall_clock_epoch"]
                        state["last_sequence_by_node"][node_id] = payload["sequence"]
                        self.save_state(state)
                        append_hash_chained_event(self.paths.events, {
                            "event": "DECISION",
                            "run_id": payload["run_id"],
                            "fixture_id": payload["fixture_id"],
                            "classification": classification,
                            "node_id": node_id,
                            "launch_instance_id": payload["launch_instance_id"],
                            "lease_id": verify_envelope(decision)["lease_id"],
                            "decision_sha256": sha256_json(decision),
                            "timestamp_epoch": time.time(),
                        })
                        return decision
                    classification, reason = CONTINUITY_REVIEW, "IDENTITY_OR_EVIDENCE_ROOT_MISMATCH"

            decision = self._issue_decision_locked(state=state, challenge=challenge, identity_payload=payload, classification=classification, lease_active=lease_active, reason=reason, ttl_seconds=ttl_seconds)
            state["last_wall_clock_by_node"][node_id] = max(float(state.get("last_wall_clock_by_node", {}).get(node_id, 0)), float(payload["wall_clock_epoch"]))
            state["last_sequence_by_node"][node_id] = max(int(state.get("last_sequence_by_node", {}).get(node_id, 0)), int(payload["sequence"]))
            self.save_state(state)
            append_hash_chained_event(self.paths.events, {
                "event": "DECISION",
                "run_id": payload["run_id"],
                "fixture_id": payload["fixture_id"],
                "classification": classification,
                "node_id": node_id,
                "launch_instance_id": payload["launch_instance_id"],
                "decision_sha256": sha256_json(decision),
                "timestamp_epoch": time.time(),
            })
            return decision

    def release(self, *, node_id: str, lease_id: str, reason: str) -> dict[str, Any]:
        with self.locked():
            state = self.load_state()
            active = state.get("active_by_node", {}).get(node_id)
            if not active or active.get("lease_id") != lease_id:
                raise G09ProtocolError("active lease not found")
            state["active_by_node"].pop(node_id, None)
            self.save_state(state)
            return append_hash_chained_event(self.paths.events, {
                "event": "LEASE_RELEASED",
                "node_id": node_id,
                "lease_id": lease_id,
                "reason": reason,
                "timestamp_epoch": time.time(),
            })

    def public_status(self) -> dict[str, Any]:
        state = self.load_state()
        return {
            "schema_version": SCHEMA_VERSION,
            "lineage_id": LINEAGE_ID,
            "owner_public_key_hex": state["owner_public_key_hex"],
            "owner_public_key_sha256": state["owner_public_key_sha256"],
            "canonical": state.get("canonical"),
            "next_lease_epoch": state.get("next_lease_epoch"),
            "active_by_node": state.get("active_by_node", {}),
            "used_challenge_nonce_count": len(state.get("used_challenge_nonces", [])),
            "event_chain": verify_hash_chained_events(self.paths.events) if self.paths.events.exists() else {"record_count": 0, "last_record_hash": ZERO_HASH},
        }


def build_guest_decision_record(
    *,
    challenge_path: Path,
    identity_proof_path: Path,
    owner_decision_path: Path,
    owner_public_key_path: Path,
    output_path: Path,
) -> dict[str, Any]:
    challenge = load_json(challenge_path)
    identity_proof = load_json(identity_proof_path)
    owner_public_hex = Path(owner_public_key_path).read_text(encoding="utf-8").strip()
    try:
        identity_payload = verify_identity_proof(
            challenge,
            identity_proof,
            expected_run_id=str(challenge.get("run_id") or ""),
            expected_lineage_id=LINEAGE_ID,
            expected_fixture_id=str(challenge.get("fixture_id") or ""),
            expected_guest_public_key_hex=str(identity_proof.get("public_key_hex") or ""),
            expected_owner_public_key_hex=owner_public_hex,
        )
        decision_payload = verify_owner_decision(
            load_json(owner_decision_path),
            expected_owner_public_key_hex=owner_public_hex,
            identity_payload=identity_payload,
            challenge=challenge,
        )
        gate = mutation_gate(decision_payload)
        status = "PASS" if decision_payload.get("classification") in {
            RESUME,
            BASELINE_ACTIVE,
            SPLIT_BRAIN_HOLD,
            FORK_SEPARATE_LINEAGE,
            REPLAY_REJECTED,
            REVIEW_HOLD_TIME_ANOMALY,
            CONTINUITY_REVIEW,
            CONTINUITY_UNRESOLVED_SERVICE_AVAILABLE,
        } else "INCOMPLETE"
        result = {
            "schema_version": SCHEMA_VERSION,
            "status": status,
            "classification": decision_payload.get("classification"),
            "reason": decision_payload.get("reason"),
            "lease_active": decision_payload.get("lease_active"),
            "lease_id": decision_payload.get("lease_id"),
            "lease_epoch": decision_payload.get("lease_epoch"),
            "run_id": decision_payload.get("run_id"),
            "lineage_id": decision_payload.get("lineage_id"),
            "fixture_id": decision_payload.get("fixture_id"),
            "node_id": decision_payload.get("node_id"),
            "launch_instance_id": decision_payload.get("launch_instance_id"),
            "boot_id": identity_payload.get("boot_id"),
            "service_available": identity_payload.get("service_available"),
            "critical_mutation_allowed": gate["critical_mutation_allowed"],
            "decision_sha256": sha256_file(owner_decision_path),
            "identity_proof_sha256": sha256_file(identity_proof_path),
            "challenge_sha256": sha256_file(challenge_path),
        }
    except Exception as exc:
        message = str(exc)
        classification = REPLAY_REJECTED if "challenge mismatch" in message or "expired" in message else OWNER_DECISION_INVALID
        result = {
            "schema_version": SCHEMA_VERSION,
            "status": "PASS_FAIL_CLOSED",
            "classification": classification,
            "reason": f"OWNER_DECISION_VALIDATION_FAILED:{type(exc).__name__}:{exc}",
            "validation_error_type": type(exc).__name__,
            "lease_active": False,
            "critical_mutation_allowed": False,
            "challenge_sha256": sha256_file(challenge_path),
            "identity_proof_sha256": sha256_file(identity_proof_path),
            "decision_sha256": sha256_file(owner_decision_path),
        }
    atomic_write_json(output_path, result)
    return result
