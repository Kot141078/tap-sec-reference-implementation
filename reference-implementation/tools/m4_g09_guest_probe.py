#!/usr/bin/env python3
"""Katy guest identity proof and owner-decision verifier for M4-G09."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from tapsec.m4.g09_protocol import (
    G09ProtocolError,
    atomic_write_json,
    build_guest_decision_record,
    create_guest_identity_proof,
)


def emit(value: dict) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True), flush=True)


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)

    proof = sub.add_parser("identity-proof")
    proof.add_argument("--challenge", type=Path, required=True)
    proof.add_argument("--owner-public-key", type=Path, required=True)
    proof.add_argument("--guest-private-key", type=Path, required=True)
    proof.add_argument("--node-id", type=Path, required=True)
    proof.add_argument("--anchor", type=Path, required=True)
    proof.add_argument("--service-key-manifest", type=Path, required=True)
    proof.add_argument("--local-witness", type=Path)
    proof.add_argument("--remote-witness", type=Path)
    proof.add_argument("--coordinator", type=Path)
    proof.add_argument("--sequence-state", type=Path, required=True)
    proof.add_argument("--service-available", action="store_true")
    proof.add_argument("--output", type=Path, required=True)

    verify = sub.add_parser("verify-decision")
    verify.add_argument("--challenge", type=Path, required=True)
    verify.add_argument("--identity-proof", type=Path, required=True)
    verify.add_argument("--owner-decision", type=Path, required=True)
    verify.add_argument("--owner-public-key", type=Path, required=True)
    verify.add_argument("--output", type=Path, required=True)

    args = parser.parse_args()
    try:
        if args.command == "identity-proof":
            result = create_guest_identity_proof(
                challenge_path=args.challenge,
                owner_public_key_path=args.owner_public_key,
                guest_private_key_path=args.guest_private_key,
                node_id_path=args.node_id,
                anchor_path=args.anchor,
                service_key_manifest_path=args.service_key_manifest,
                local_witness_path=args.local_witness,
                remote_witness_path=args.remote_witness,
                coordinator_path=args.coordinator,
                sequence_state_path=args.sequence_state,
                service_available=args.service_available,
                wall_clock_epoch=None,
            )
            atomic_write_json(args.output, result)
            emit(result)
            return 0
        result = build_guest_decision_record(
            challenge_path=args.challenge,
            identity_proof_path=args.identity_proof,
            owner_decision_path=args.owner_decision,
            owner_public_key_path=args.owner_public_key,
            output_path=args.output,
        )
        emit(result)
        return 0 if result.get("status") in {"PASS", "PASS_FAIL_CLOSED"} else 2
    except Exception as exc:
        result = {
            "schema_version": 3,
            "status": "FAIL_G09_GUEST_PROBE",
            "error_type": type(exc).__name__,
            "error": str(exc),
        }
        if "output" in vars(args):
            atomic_write_json(args.output, result)
        emit(result)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
