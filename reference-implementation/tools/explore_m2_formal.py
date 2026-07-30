#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from collections import deque
from dataclasses import dataclass, asdict
from pathlib import Path


@dataclass(frozen=True)
class State:
    phase: str = "IDLE"
    receipt: str = "NONE"
    committed: bool = False
    recovery: bool = False
    base_version: int = 0
    current_version: int = 0


def successors(s: State, allow_forged: bool):
    if s.phase == "IDLE":
        yield "Prepare", State("PREPARED", s.receipt, s.committed, s.recovery, s.current_version, s.current_version)
    if s.phase == "PREPARED":
        yield "Witness", State("WITNESSED", "VALID", s.committed, s.recovery, s.base_version, s.current_version)
        if allow_forged:
            yield "ForgeReceipt", State("WITNESSED", "FORGED", s.committed, s.recovery, s.base_version, s.current_version)
        yield "Crash", State("RECOVERY_HOLD", s.receipt, False, True, s.base_version, s.current_version)
    if s.phase in {"PREPARED", "WITNESSED"} and s.current_version < 2:
        yield "ConcurrentAdvance", State(s.phase, s.receipt, s.committed, s.recovery, s.base_version, s.current_version + 1)
    if s.phase == "WITNESSED":
        if s.base_version == s.current_version:
            yield "Commit", State("COMMITTED", s.receipt, True, s.recovery, s.base_version, s.current_version)
        else:
            yield "ConflictHold", State("CONFLICT_HOLD", s.receipt, s.committed, True, s.base_version, s.current_version)
        yield "Crash", State("RECOVERY_HOLD", s.receipt, False, True, s.base_version, s.current_version)
    if s.phase in {"RECOVERY_HOLD", "CONFLICT_HOLD"}:
        yield "Abort", State("ABORTED", s.receipt, False, False, s.base_version, s.current_version)


def violation(s: State):
    issues=[]
    if s.committed and s.receipt != "VALID": issues.append("CommitRequiresValidReceipt")
    if s.committed and s.base_version != s.current_version: issues.append("CommitRequiresVersionMatch")
    if s.recovery and s.committed: issues.append("RecoveryCannotBeCommitted")
    return issues


def explore(allow_forged: bool):
    init=State(); q=deque([(init,[])]); seen={init}
    while q:
        state,trace=q.popleft()
        issues=violation(state)
        if issues:
            return {"status":"FAIL","states":len(seen),"violations":issues,"trace":[*trace,{"state":asdict(state)}]}
        for action,nxt in successors(state,allow_forged):
            if nxt not in seen:
                seen.add(nxt); q.append((nxt,[*trace,{"action":action,"state":asdict(nxt)}]))
    return {"status":"PASS","states":len(seen),"violations":[],"trace":[]}


def main():
    p=argparse.ArgumentParser(); p.add_argument('--output',default='evidence/m2_formal_explorer.json'); a=p.parse_args()
    safe=explore(False); unsafe=explore(True)
    record={"evidence_class":"E2_BOUNDED_PYTHON_EXPLORER","safe":safe,"unsafe":unsafe,"expected":{"safe":"PASS","unsafe":"FAIL"},"status":"PASS" if safe['status']=='PASS' and unsafe['status']=='FAIL' and 'CommitRequiresValidReceipt' in unsafe['violations'] else 'FAIL',"limitations":["This bounded Python explorer is not TLC and does not claim TLA+ semantic execution."]}
    Path(a.output).write_text(json.dumps(record,indent=2)+'\n')
    print(json.dumps(record,indent=2)); return 0 if record['status']=='PASS' else 1
if __name__=='__main__': raise SystemExit(main())
