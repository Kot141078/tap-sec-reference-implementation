#!/usr/bin/env python3
"""Host CLI for exact-QEMU M4-G08 checkpoint power cuts."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from tapsec.m4.g08_controller import (
    G08ControllerError,
    capture_start_context,
    create_challenge,
    execute_checkpoint_power_cut,
)


def emit(value: dict) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True), flush=True)


def common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--lineage-id", required=True)
    parser.add_argument("--fixture-id", choices=("M4-FX-24", "M4-FX-25"), required=True)
    parser.add_argument("--qemu-pid", type=int, required=True)
    parser.add_argument("--qmp-socket", type=Path, required=True)
    parser.add_argument("--qmp-name", required=True)
    parser.add_argument("--overlay", type=Path, required=True)


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    challenge = sub.add_parser("challenge")
    common(challenge)
    challenge.add_argument("--output", type=Path, required=True)
    challenge.add_argument("--freshness-seconds", type=int, default=180)

    context = sub.add_parser("context")
    common(context)
    context.add_argument("--output", type=Path, required=True)

    kill = sub.add_parser("kill")
    common(kill)
    kill.add_argument("--challenge", type=Path, required=True)
    kill.add_argument("--checkpoint-proof", type=Path, required=True)
    kill.add_argument("--journal-copy", type=Path, required=True)
    kill.add_argument("--consumed-root", type=Path, required=True)
    kill.add_argument("--output", type=Path, required=True)
    kill.add_argument("--ledger", type=Path, required=True)
    kill.add_argument("--wait-timeout", type=float, default=30.0)

    args = parser.parse_args()
    try:
        if args.command == "challenge":
            result = create_challenge(
                output=args.output,
                run_id=args.run_id,
                lineage_id=args.lineage_id,
                fixture_id=args.fixture_id,
                pid=args.qemu_pid,
                qmp_socket=args.qmp_socket,
                expected_qmp_name=args.qmp_name,
                overlay_path=args.overlay,
                freshness_seconds=args.freshness_seconds,
            )
            emit(result)
            return 0
        if args.command == "context":
            result = capture_start_context(
                output=args.output,
                run_id=args.run_id,
                lineage_id=args.lineage_id,
                fixture_id=args.fixture_id,
                pid=args.qemu_pid,
                qmp_socket=args.qmp_socket,
                expected_qmp_name=args.qmp_name,
                overlay_path=args.overlay,
            )
            emit(result)
            return 0
        result = execute_checkpoint_power_cut(
            challenge_path=args.challenge,
            proof_path=args.checkpoint_proof,
            journal_path=args.journal_copy,
            consumed_root=args.consumed_root,
            output_path=args.output,
            ledger_path=args.ledger,
            fixture_id=args.fixture_id,
            run_id=args.run_id,
            lineage_id=args.lineage_id,
            pid=args.qemu_pid,
            qmp_socket=args.qmp_socket,
            expected_qmp_name=args.qmp_name,
            overlay_path=args.overlay,
            wait_timeout=args.wait_timeout,
        )
        emit(result)
        return 0 if result.get("status") == "PASS" else 2
    except G08ControllerError as exc:
        emit({"schema_version": 2, "status": "FAIL_G08_HOST_CONTROLLER", "error": str(exc)})
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
