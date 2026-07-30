#!/usr/bin/env python3
"""Guest-side direct M4-G08 checkpoint/recovery helper."""

from __future__ import annotations

import argparse
import json
import signal
import time
from pathlib import Path

from tapsec.m4.g08_protocol import (
    G08ProtocolError,
    arm_checkpoint,
    assess_generation_pair,
    atomic_write_json,
    recover_checkpoint,
    run_file_rollback_fixture,
    write_generation,
)


def emit(value: dict) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True), flush=True)


def wait_for_power_cut() -> None:
    signal.signal(signal.SIGTERM, lambda *_: None)
    signal.signal(signal.SIGINT, lambda *_: None)
    while True:
        time.sleep(3600)


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)

    arm = sub.add_parser("arm")
    arm.add_argument("--scenario-root", type=Path, required=True)
    arm.add_argument("--challenge", type=Path, required=True)
    arm.add_argument("--fixture-id", choices=("M4-FX-24", "M4-FX-25"), required=True)
    arm.add_argument("--run-id", required=True)
    arm.add_argument("--lineage-id", required=True)
    arm.add_argument("--node-id", required=True)
    arm.add_argument("--launch-lease-id", required=True)
    arm.add_argument("--no-wait", action="store_true", help="tests only; production fixture must wait for whole-VM kill")

    recover = sub.add_parser("recover")
    recover.add_argument("--scenario-root", type=Path, required=True)
    recover.add_argument("--fixture-id", choices=("M4-FX-24", "M4-FX-25"), required=True)
    recover.add_argument("--run-id", required=True)
    recover.add_argument("--lineage-id", required=True)
    recover.add_argument("--output", type=Path)

    rollback = sub.add_parser("file-rollback")
    rollback.add_argument("--root", type=Path, required=True)
    rollback.add_argument("--fixture-id", choices=("M4-FX-27", "M4-FX-28"), required=True)
    rollback.add_argument("--run-id", required=True)
    rollback.add_argument("--output", type=Path)

    generation = sub.add_parser("write-generation")
    generation.add_argument("--path", type=Path, required=True)
    generation.add_argument("--generation", type=int, required=True)
    generation.add_argument("--kind", choices=("local", "remote"), required=True)
    generation.add_argument("--run-id", required=True)

    assess = sub.add_parser("assess-generation")
    assess.add_argument("--local", type=Path, required=True)
    assess.add_argument("--remote", type=Path, required=True)
    assess.add_argument("--fixture-id", required=True)
    assess.add_argument("--run-id", required=True)
    assess.add_argument("--output", type=Path)

    args = parser.parse_args()
    try:
        if args.command == "arm":
            result = arm_checkpoint(
                scenario_root=args.scenario_root,
                challenge_path=args.challenge,
                fixture_id=args.fixture_id,
                run_id=args.run_id,
                lineage_id=args.lineage_id,
                node_id=args.node_id,
                launch_lease_id=args.launch_lease_id,
            )
            emit(result)
            if not args.no_wait:
                wait_for_power_cut()
            return 0
        if args.command == "recover":
            result = recover_checkpoint(
                scenario_root=args.scenario_root,
                fixture_id=args.fixture_id,
                run_id=args.run_id,
                lineage_id=args.lineage_id,
            )
            if args.output:
                atomic_write_json(args.output, result)
            emit(result)
            return 0
        if args.command == "file-rollback":
            result = run_file_rollback_fixture(args.root, fixture_id=args.fixture_id, run_id=args.run_id)
            if args.output:
                atomic_write_json(args.output, result)
            emit(result)
            return 0
        if args.command == "write-generation":
            result = write_generation(args.path, args.generation, kind=args.kind, run_id=args.run_id)
            emit(result)
            return 0
        if args.command == "assess-generation":
            result = assess_generation_pair(args.local, args.remote, fixture_id=args.fixture_id, run_id=args.run_id)
            if args.output:
                atomic_write_json(args.output, result)
            emit(result)
            return 0
    except G08ProtocolError as exc:
        emit({"schema_version": 2, "status": "FAIL_G08_GUEST_PROTOCOL", "error": str(exc)})
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
