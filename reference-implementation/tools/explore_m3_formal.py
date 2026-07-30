#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from collections import deque
from dataclasses import asdict, dataclass
from pathlib import Path


@dataclass(frozen=True)
class State:
    phase: str = "IDLE"
    expected_uid: int = 33003
    actual_uid: int = 33003
    anchor_available: bool = True
    anchor_valid: bool = False
    witness_rolled_back: bool = False
    append_after_rollback: bool = False
    committed: bool = False


def successors(s: State, unsafe: bool):
    if s.phase == "IDLE":
        yield "Prepare", State("PREPARED", s.expected_uid, s.actual_uid, s.anchor_available, s.anchor_valid, s.witness_rolled_back, s.append_after_rollback, s.committed)
    if unsafe and s.phase == "PREPARED":
        yield "WrongPeer", State(s.phase, s.expected_uid, 33999, s.anchor_available, s.anchor_valid, s.witness_rolled_back, s.append_after_rollback, s.committed)
    if s.phase == "PREPARED" and s.actual_uid == s.expected_uid and s.anchor_available and not s.witness_rolled_back:
        yield "Anchor", State("ANCHORED", s.expected_uid, s.actual_uid, s.anchor_available, True, s.witness_rolled_back, s.append_after_rollback, s.committed)
    if s.phase == "ANCHORED" and s.actual_uid == s.expected_uid and s.anchor_valid and not s.witness_rolled_back:
        yield "Commit", State("COMMITTED", s.expected_uid, s.actual_uid, s.anchor_available, s.anchor_valid, s.witness_rolled_back, s.append_after_rollback, True)
    if s.phase in {"IDLE", "PREPARED", "ANCHORED"} and s.anchor_available:
        phase = "HOLD" if s.phase == "ANCHORED" else s.phase
        yield "AnchorOutage", State(phase, s.expected_uid, s.actual_uid, False, False if s.phase == "ANCHORED" else s.anchor_valid, s.witness_rolled_back, s.append_after_rollback, s.committed)
    if s.phase in {"IDLE", "PREPARED", "ANCHORED"} and not s.witness_rolled_back:
        yield "RollbackWitness", State("DEGRADED", s.expected_uid, s.actual_uid, s.anchor_available, False, True, s.append_after_rollback, s.committed)
    if unsafe and s.phase in {"PREPARED", "ANCHORED", "DEGRADED"}:
        yield "UnsafeCommit", State("COMMITTED", s.expected_uid, s.actual_uid, s.anchor_available, s.anchor_valid, s.witness_rolled_back, s.append_after_rollback, True)
    if unsafe and s.witness_rolled_back and not s.append_after_rollback:
        yield "UnsafeAppendAfterRollback", State(s.phase, s.expected_uid, s.actual_uid, s.anchor_available, s.anchor_valid, s.witness_rolled_back, True, s.committed)


def violations(s: State) -> list[str]:
    issues: list[str] = []
    if s.committed and s.actual_uid != s.expected_uid:
        issues.append("CommitRequiresPeerIdentity")
    if s.committed and not s.anchor_valid:
        issues.append("CommitRequiresValidAnchor")
    if s.witness_rolled_back and s.committed:
        issues.append("RollbackBlocksCommit")
    if s.witness_rolled_back and s.append_after_rollback:
        issues.append("RollbackBlocksAppend")
    return issues


def explore(unsafe: bool) -> dict:
    init = State()
    queue = deque([(init, [])])
    seen = {init}
    while queue:
        state, trace = queue.popleft()
        issues = violations(state)
        if issues:
            return {
                "status": "FAIL",
                "states": len(seen),
                "violations": issues,
                "trace": [*trace, {"state": asdict(state)}],
            }
        for action, nxt in successors(state, unsafe):
            if nxt not in seen:
                seen.add(nxt)
                queue.append((nxt, [*trace, {"action": action, "state": asdict(nxt)}]))
    return {"status": "PASS", "states": len(seen), "violations": [], "trace": []}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default="evidence/m3_formal_explorer.json")
    args = parser.parse_args()
    safe = explore(False)
    unsafe = explore(True)
    expected_violation = {"CommitRequiresPeerIdentity", "CommitRequiresValidAnchor", "RollbackBlocksCommit", "RollbackBlocksAppend"}
    record = {
        "evidence_class": "E2_BOUNDED_PYTHON_EXPLORER",
        "model": "M3_HostAnchoredCommit",
        "safe": safe,
        "unsafe": unsafe,
        "expected": {"safe": "PASS", "unsafe": "FAIL"},
        "status": "PASS" if safe["status"] == "PASS" and unsafe["status"] == "FAIL" and bool(expected_violation.intersection(unsafe["violations"])) else "FAIL",
        "limitations": [
            "This bounded Python explorer is not TLC and does not claim TLA+ semantic execution.",
            "It models selected host-boundary guards, not Linux kernel semantics or a hostile root administrator.",
        ],
    }
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(record, indent=2))
    return 0 if record["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
