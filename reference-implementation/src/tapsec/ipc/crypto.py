from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import stat
import tempfile
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from ..errors import IPCAuthenticationError, KeyCustodyError


MIN_KEY_BYTES = 32


def canonical_json(value: Any) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def sha256_hex(value: Any) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()


def hmac_hex(key: bytes, value: Any) -> str:
    return hmac.new(key, canonical_json(value), hashlib.sha256).hexdigest()


def verify_hmac(key: bytes, value: Any, claimed_mac: str) -> None:
    expected = hmac_hex(key, value)
    if not hmac.compare_digest(expected, claimed_mac):
        raise IPCAuthenticationError("IPC message authentication failed")


def random_nonce() -> str:
    return base64.urlsafe_b64encode(secrets.token_bytes(18)).decode("ascii").rstrip("=")


def _fsync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def ensure_private_directory(path: Path, *, create: bool = True) -> Path:
    path = path.resolve()
    if create:
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not path.is_dir():
        raise KeyCustodyError(f"key directory is not a directory: {path}")
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode & 0o077:
        raise KeyCustodyError(
            f"key directory permissions are too broad: {path} mode={oct(mode)}"
        )
    return path


def write_private_key(path: Path, key: bytes | None = None, *, overwrite: bool = False, durable: bool = True) -> bytes:
    path = path.resolve()
    ensure_private_directory(path.parent)
    if path.exists() and not overwrite:
        return load_private_key(path)
    key = key or secrets.token_bytes(MIN_KEY_BYTES)
    if len(key) < MIN_KEY_BYTES:
        raise KeyCustodyError("IPC key must be at least 256 bits")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if not overwrite:
        flags |= os.O_EXCL
    try:
        fd = os.open(path, flags, 0o600)
    except FileExistsError:
        return load_private_key(path)
    try:
        os.write(fd, base64.urlsafe_b64encode(key) + b"\n")
        if durable:
            os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(path, 0o600)
    if durable:
        _fsync_dir(path.parent)
    return key


def load_private_key(path: Path) -> bytes:
    path = path.resolve()
    if not path.is_file():
        raise KeyCustodyError(f"key file does not exist: {path}")
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode & 0o077:
        raise KeyCustodyError(
            f"key file permissions are too broad: {path} mode={oct(mode)}"
        )
    try:
        key = base64.urlsafe_b64decode(path.read_bytes().strip())
    except Exception as exc:  # pragma: no cover - defensive parse boundary
        raise KeyCustodyError(f"cannot decode key file {path}: {exc}") from exc
    if len(key) < MIN_KEY_BYTES:
        raise KeyCustodyError(f"key file is shorter than {MIN_KEY_BYTES} bytes: {path}")
    return key


def write_ed25519_keypair(
    private_path: Path,
    public_path: Path,
    *,
    overwrite: bool = False,
    durable: bool = True,
) -> tuple[bytes, bytes]:
    """Create one Ed25519 key pair with strict private-key permissions.

    The public key is written separately so callers can verify service responses
    without possessing the service signing key.
    """
    private_path = private_path.resolve()
    public_path = public_path.resolve()
    ensure_private_directory(private_path.parent)
    public_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(public_path.parent, 0o700)
    if private_path.exists() and public_path.exists() and not overwrite:
        private_raw = _load_raw_key(private_path, private=True)
        public_raw = _load_raw_key(public_path, private=False)
        private = Ed25519PrivateKey.from_private_bytes(private_raw)
        derived = private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        if not hmac.compare_digest(derived, public_raw):
            raise KeyCustodyError("Ed25519 private/public key files do not match")
        return private_raw, public_raw
    private = Ed25519PrivateKey.generate()
    private_raw = private.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    public_raw = private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    _write_raw_key(private_path, private_raw, mode=0o600, overwrite=overwrite, durable=durable)
    _write_raw_key(public_path, public_raw, mode=0o644, overwrite=overwrite, durable=durable)
    return private_raw, public_raw


def _write_raw_key(
    path: Path, raw: bytes, *, mode: int, overwrite: bool, durable: bool
) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if not overwrite:
        flags |= os.O_EXCL
    try:
        fd = os.open(path, flags, mode)
    except FileExistsError:
        return
    try:
        os.write(fd, base64.urlsafe_b64encode(raw) + b"\n")
        if durable:
            os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(path, mode)
    if durable:
        _fsync_dir(path.parent)


def _load_raw_key(path: Path, *, private: bool) -> bytes:
    path = path.resolve()
    if not path.is_file():
        raise KeyCustodyError(f"key file does not exist: {path}")
    mode = stat.S_IMODE(path.stat().st_mode)
    if private and mode & 0o077:
        raise KeyCustodyError(
            f"private key permissions are too broad: {path} mode={oct(mode)}"
        )
    try:
        raw = base64.urlsafe_b64decode(path.read_bytes().strip())
    except Exception as exc:
        raise KeyCustodyError(f"cannot decode key file {path}: {exc}") from exc
    if len(raw) != 32:
        raise KeyCustodyError(f"Ed25519 key must be exactly 32 bytes: {path}")
    return raw


def load_ed25519_private(path: Path) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(_load_raw_key(path, private=True))


def load_ed25519_public(path: Path) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(_load_raw_key(path, private=False))


def ed25519_sign(private_key: Ed25519PrivateKey, value: Any) -> str:
    return private_key.sign(canonical_json(value)).hex()


def ed25519_verify(public_key: Ed25519PublicKey, value: Any, signature: str) -> None:
    try:
        raw = bytes.fromhex(signature)
        public_key.verify(raw, canonical_json(value))
    except (ValueError, InvalidSignature) as exc:
        raise IPCAuthenticationError("Ed25519 signature verification failed") from exc


class AtomicSequence:
    """Crash-tolerant, process-local monotonic request sequence.

    The file is not a security root by itself. The server also persists the last
    accepted sequence and exact request IDs. Sequence rollback therefore causes
    fail-closed rejection instead of granting authority.
    """

    def __init__(self, path: Path, *, durable: bool = True):
        self.path = path.resolve()
        self.durable = durable
        ensure_private_directory(self.path.parent)
        if self.path.exists():
            mode = stat.S_IMODE(self.path.stat().st_mode)
            if mode & 0o077:
                raise KeyCustodyError(
                    f"sequence file permissions are too broad: {self.path} mode={oct(mode)}"
                )

    def next(self) -> int:
        current = 0
        if self.path.exists():
            raw = self.path.read_text(encoding="ascii").strip()
            current = int(raw or "0")
        value = current + 1
        fd, tmp_name = tempfile.mkstemp(prefix=self.path.name + ".", dir=self.path.parent)
        tmp = Path(tmp_name)
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, f"{value}\n".encode("ascii"))
            if self.durable:
                os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, self.path)
        os.chmod(self.path, 0o600)
        if self.durable:
            _fsync_dir(self.path.parent)
        return value
