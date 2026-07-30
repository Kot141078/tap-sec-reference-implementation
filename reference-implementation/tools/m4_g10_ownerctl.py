#!/usr/bin/env python3
"""Generate/sign owner-freeze decisions without exposing the private key."""

from __future__ import annotations

import argparse
import json
import os
import secrets
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

from tapsec.m4.g10_protocol import make_owner_decision, public_key_hex, atomic_write_json


def write_private(path: Path, key: Ed25519PrivateKey) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)


def load_private(path: Path) -> Ed25519PrivateKey:
    raw = path.read_bytes()
    if len(raw) != 32:
        raise SystemExit("invalid owner private key")
    return Ed25519PrivateKey.from_private_bytes(raw)


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    keygen = sub.add_parser("keygen")
    keygen.add_argument("--private", type=Path, required=True)
    keygen.add_argument("--public", type=Path, required=True)
    sign = sub.add_parser("sign")
    sign.add_argument("--private", type=Path, required=True)
    sign.add_argument("--run-id", required=True)
    sign.add_argument("--action", choices=("FREEZE", "ADVANCE"), required=True)
    sign.add_argument("--freeze-epoch", type=int, required=True)
    sign.add_argument("--prior-state-hash", required=True)
    sign.add_argument("--witness-ref", required=True)
    sign.add_argument("--target-stage")
    sign.add_argument("--nonce")
    sign.add_argument("--ttl", type=int, default=300)
    sign.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "keygen":
        key = Ed25519PrivateKey.generate()
        write_private(args.private, key)
        args.public.parent.mkdir(parents=True, exist_ok=True)
        args.public.write_text(public_key_hex(key) + "\n", encoding="utf-8")
        os.chmod(args.public, 0o644)
        print(json.dumps({"status": "PASS", "public_key_hex": public_key_hex(key), "private_key_path": str(args.private), "private_key_exported_to_evidence": False}, indent=2))
        return 0
    key = load_private(args.private)
    envelope = make_owner_decision(
        key,
        run_id=args.run_id,
        action=args.action,
        freeze_epoch=args.freeze_epoch,
        nonce=args.nonce or secrets.token_hex(32),
        prior_state_hash=args.prior_state_hash,
        witness_ref=args.witness_ref,
        target_stage=args.target_stage,
        ttl_s=args.ttl,
    )
    atomic_write_json(args.output, envelope, mode=0o644)
    print(json.dumps({"status": "PASS", "output": str(args.output), "public_key_hex": public_key_hex(key)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
