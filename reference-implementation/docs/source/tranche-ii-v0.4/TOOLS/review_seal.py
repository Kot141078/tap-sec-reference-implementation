#!/usr/bin/env python3
"""Commit-before-reveal review sealing demo using AES-256-GCM.

This tool demonstrates integrity and delayed reveal mechanics. It does not prove
reviewer independence and is not a key-management system.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def seal(args: argparse.Namespace) -> int:
    plaintext = Path(args.input).read_bytes()
    key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    metadata = {
        "protocol": "REVIEW-SEAL-v0.3", "submission_id": args.submission_id,
        "reviewer_id": args.reviewer_id, "round_id": args.round_id,
        "created_at": now(), "reveal_after": args.reveal_after,
        "plaintext_sha256": sha256_bytes(plaintext),
    }
    aad = canonical(metadata)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    sealed = {
        "metadata": metadata, "algorithm": "AES-256-GCM",
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
    }
    sealed_bytes = canonical(sealed)
    receipt = {**metadata, "algorithm": "AES-256-GCM", "sealed_sha256": sha256_bytes(sealed_bytes)}
    write_json(Path(args.sealed), sealed)
    write_json(Path(args.receipt), receipt)
    Path(args.key_out).write_text(key.hex() + "\n", encoding="ascii")
    return 0


def verify_payload(sealed_path: Path, receipt_path: Path, key_path: Path) -> tuple[dict[str, Any], bytes | None]:
    sealed = json.loads(sealed_path.read_text(encoding="utf-8"))
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    key = bytes.fromhex(key_path.read_text(encoding="ascii").strip())
    sealed_hash_ok = sha256_bytes(canonical(sealed)) == receipt["sealed_sha256"]
    metadata_ok = all(sealed["metadata"].get(k) == receipt.get(k) for k in ["protocol","submission_id","reviewer_id","round_id","created_at","reveal_after","plaintext_sha256"])
    plaintext = None
    decrypt_ok = False
    commitment_ok = False
    error = None
    try:
        plaintext = AESGCM(key).decrypt(base64.b64decode(sealed["nonce_b64"]), base64.b64decode(sealed["ciphertext_b64"]), canonical(sealed["metadata"]))
        decrypt_ok = True
        commitment_ok = sha256_bytes(plaintext) == receipt["plaintext_sha256"]
    except Exception as exc:  # cryptography intentionally hides detailed auth failure
        error = type(exc).__name__
    result = {
        "status": "PASS" if sealed_hash_ok and metadata_ok and decrypt_ok and commitment_ok else "FAIL",
        "sealed_hash_ok": sealed_hash_ok, "metadata_ok": metadata_ok,
        "decrypt_ok": decrypt_ok, "plaintext_commitment_ok": commitment_ok,
        "error": error,
        "claim_limit": "Integrity/reveal demonstration only; reviewer independence is not established.",
    }
    return result, plaintext


def verify(args: argparse.Namespace) -> int:
    result, _ = verify_payload(Path(args.sealed), Path(args.receipt), Path(args.key))
    if args.result:
        write_json(Path(args.result), result)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["status"] == "PASS" else 1


def reveal(args: argparse.Namespace) -> int:
    result, plaintext = verify_payload(Path(args.sealed), Path(args.receipt), Path(args.key))
    if result["status"] != "PASS" or plaintext is None:
        print(json.dumps(result, ensure_ascii=False, indent=2), file=sys.stderr)
        return 1
    receipt = json.loads(Path(args.receipt).read_text(encoding="utf-8"))
    reveal_after = datetime.fromisoformat(receipt["reveal_after"].replace("Z", "+00:00"))
    if datetime.now(timezone.utc) < reveal_after and not args.demo_allow_early:
        print("reveal deadline has not passed", file=sys.stderr)
        return 3
    Path(args.output).write_bytes(plaintext)
    return 0


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("seal")
    s.add_argument("--input", required=True); s.add_argument("--sealed", required=True); s.add_argument("--receipt", required=True); s.add_argument("--key-out", required=True)
    s.add_argument("--submission-id", required=True); s.add_argument("--reviewer-id", required=True); s.add_argument("--round-id", required=True); s.add_argument("--reveal-after", required=True)
    s.set_defaults(func=seal)
    v = sub.add_parser("verify")
    v.add_argument("--sealed", required=True); v.add_argument("--receipt", required=True); v.add_argument("--key", required=True); v.add_argument("--result")
    v.set_defaults(func=verify)
    r = sub.add_parser("reveal")
    r.add_argument("--sealed", required=True); r.add_argument("--receipt", required=True); r.add_argument("--key", required=True); r.add_argument("--output", required=True); r.add_argument("--demo-allow-early", action="store_true")
    r.set_defaults(func=reveal)
    return p


def main() -> int:
    args = parser().parse_args()
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
