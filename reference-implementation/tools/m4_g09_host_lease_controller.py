#!/usr/bin/env python3
"""Host-side durable owner-authorized lease controller for M4-G09."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from tapsec.m4.g08_controller import validate_qemu_binding
from tapsec.m4.g09_protocol import (
    DurableLeaseRegistry,
    G09ProtocolError,
    LINEAGE_ID,
    atomic_write_bytes,
    atomic_write_json,
    load_json,
    sha256_file,
)


def emit(value: dict) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True), flush=True)


def add_qemu_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--fixture-id", required=True)
    parser.add_argument("--qemu-pid", type=int, required=True)
    parser.add_argument("--qmp-socket", type=Path, required=True)
    parser.add_argument("--qmp-name", required=True)
    parser.add_argument("--overlay", type=Path, required=True)
    parser.add_argument("--launch-instance-id", required=True)
    parser.add_argument("--overlay-chain-hash", required=True)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--registry-root", type=Path, required=True)
    sub = parser.add_subparsers(dest="command", required=True)

    challenge = sub.add_parser("challenge")
    add_qemu_args(challenge)
    challenge.add_argument("--output", type=Path, required=True)
    challenge.add_argument("--context-output", type=Path)
    challenge.add_argument("--freshness-seconds", type=int, default=180)

    enroll = sub.add_parser("enroll")
    enroll.add_argument("--challenge", type=Path, required=True)
    enroll.add_argument("--proof", type=Path, required=True)
    enroll.add_argument("--owner-authorization-sha256", required=True)
    enroll.add_argument("--predecessor-primary-sha256", required=True)
    enroll.add_argument("--predecessor-witness-sha256", required=True)
    enroll.add_argument("--output", type=Path, required=True)

    decide = sub.add_parser("decide")
    decide.add_argument("--challenge", type=Path, required=True)
    decide.add_argument("--proof", type=Path, required=True)
    decide.add_argument("--output", type=Path, required=True)

    public_key = sub.add_parser("public-key")
    public_key.add_argument("--output", type=Path, required=True)

    status = sub.add_parser("status")
    status.add_argument("--output", type=Path, required=True)

    release = sub.add_parser("release")
    release.add_argument("--node-id", required=True)
    release.add_argument("--lease-id", required=True)
    release.add_argument("--reason", required=True)
    release.add_argument("--output", type=Path, required=True)

    args = parser.parse_args()
    registry = DurableLeaseRegistry(args.registry_root)
    try:
        if args.command == "challenge":
            binding = validate_qemu_binding(
                pid=args.qemu_pid,
                qmp_socket=args.qmp_socket,
                expected_qmp_name=args.qmp_name,
                overlay_path=args.overlay,
            )
            challenge_payload = registry.create_challenge(
                run_id=args.run_id,
                fixture_id=args.fixture_id,
                qemu_binding=binding,
                launch_instance_id=args.launch_instance_id,
                overlay_chain_hash=args.overlay_chain_hash,
                freshness_seconds=args.freshness_seconds,
            )
            atomic_write_json(args.output, challenge_payload)
            if args.context_output is not None:
                atomic_write_json(args.context_output, {
                    "schema_version": 3,
                    "run_id": args.run_id,
                    "lineage_id": LINEAGE_ID,
                    "fixture_id": args.fixture_id,
                    "launch_instance_id": args.launch_instance_id,
                    "overlay_chain_hash": args.overlay_chain_hash,
                    "qemu_binding": binding,
                })
            emit(challenge_payload)
            return 0
        if args.command == "enroll":
            challenge_payload = load_json(args.challenge)
            proof = load_json(args.proof)
            result = registry.initialize_baseline(
                challenge=challenge_payload,
                proof=proof,
                owner_authorization_sha256=args.owner_authorization_sha256,
                predecessor_primary_sha256=args.predecessor_primary_sha256,
                predecessor_witness_sha256=args.predecessor_witness_sha256,
            )
            atomic_write_json(args.output, result)
            emit(result)
            return 0
        if args.command == "decide":
            result = registry.decide(challenge=load_json(args.challenge), proof=load_json(args.proof))
            atomic_write_json(args.output, result)
            emit(result)
            return 0
        if args.command == "public-key":
            atomic_write_bytes(args.output, (registry.owner_public_key_hex + "\n").encode("ascii"), mode=0o644)
            result = {
                "schema_version": 3,
                "status": "PASS",
                "owner_public_key_hex": registry.owner_public_key_hex,
                "output": str(args.output),
                "output_sha256": sha256_file(args.output),
            }
            emit(result)
            return 0
        if args.command == "status":
            result = registry.public_status()
            atomic_write_json(args.output, result)
            emit(result)
            return 0
        if args.command == "release":
            result = registry.release(node_id=args.node_id, lease_id=args.lease_id, reason=args.reason)
            atomic_write_json(args.output, result)
            emit(result)
            return 0
    except Exception as exc:
        result = {
            "schema_version": 3,
            "status": "FAIL_G09_HOST_CONTROLLER",
            "error_type": type(exc).__name__,
            "error": str(exc),
        }
        if "output" in vars(args):
            atomic_write_json(args.output, result)
        emit(result)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
