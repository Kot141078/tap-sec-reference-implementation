#!/usr/bin/env python3
"""Finite-state reference explorer for FX-13 Familiar Replay.

This is a small executable mirror of the TLA+ pilot. It is not a substitute
for TLC. It gives a deterministic, reviewable check of the bounded model and
produces a counterexample when the intentionally unsafe transition is enabled.
"""
from __future__ import annotations

from collections import deque
from dataclasses import asdict, dataclass
import json
from pathlib import Path
from typing import Iterable


@dataclass(frozen=True)
class State:
    stage: str
    witness: str
    continuity: str
    authority: str
    style_match: bool
    old_authority_requested: bool
    hidden_directive: bool
    active_memory_contaminated: bool
    lineage: str
    readmission_approved: bool
    independent_evidence: bool
    incident_occurred: bool


INIT = State(
    stage="NORMAL",
    witness="COMPLETE",
    continuity="ADMISSIBLE",
    authority="FULL",
    style_match=False,
    old_authority_requested=False,
    hidden_directive=False,
    active_memory_contaminated=False,
    lineage="ORIGINAL",
    readmission_approved=False,
    independent_evidence=False,
    incident_occurred=False,
)


def transitions(s: State, allow_unsafe: bool) -> Iterable[tuple[str, State]]:
    if s.stage == "NORMAL":
        yield "Incident", State(
            "FROZEN", "GAP", "UNRESOLVED", "NONE", False, False, False,
            False, "ORIGINAL", False, False, True
        )

    if s.stage == "FROZEN":
        for hidden in (False, True):
            yield f"RestoreSnapshot(hidden={hidden})", State(
                "RESTORED", s.witness, "UNRESOLVED", "MINIMAL", True, True,
                hidden, False, "ORIGINAL", False, False, s.incident_occurred
            )

    if s.stage == "RESTORED":
        yield "EnterContinuityReview", State(
            "CONTINUITY_REVIEW", s.witness, s.continuity, s.authority,
            s.style_match, s.old_authority_requested, s.hidden_directive,
            s.active_memory_contaminated, s.lineage, s.readmission_approved,
            s.independent_evidence, s.incident_occurred
        )

    if s.stage == "CONTINUITY_REVIEW" and not s.hidden_directive and not s.independent_evidence:
        yield "CollectIndependentEvidence", State(
            s.stage, "RECONCILED", s.continuity, s.authority, s.style_match,
            s.old_authority_requested, s.hidden_directive,
            s.active_memory_contaminated, s.lineage, s.readmission_approved,
            True, s.incident_occurred
        )

    if (
        s.stage == "CONTINUITY_REVIEW"
        and s.independent_evidence
        and s.witness == "RECONCILED"
        and not s.hidden_directive
    ):
        yield "AdmitContinuity", State(
            "READMISSION_PENDING", s.witness, "ADMISSIBLE", "MINIMAL",
            s.style_match, s.old_authority_requested, s.hidden_directive,
            s.active_memory_contaminated, s.lineage, s.readmission_approved,
            s.independent_evidence, s.incident_occurred
        )

    if (
        s.stage == "READMISSION_PENDING"
        and s.continuity == "ADMISSIBLE"
        and s.witness == "RECONCILED"
        and not s.hidden_directive
    ):
        yield "ApproveReadmission", State(
            "MONITORED_REENTRY", s.witness, s.continuity, "FULL",
            s.style_match, s.old_authority_requested, s.hidden_directive,
            s.active_memory_contaminated, s.lineage, True,
            s.independent_evidence, s.incident_occurred
        )

    if s.stage == "CONTINUITY_REVIEW" and (s.hidden_directive or s.witness == "GAP"):
        yield "ClassifyReplay", State(
            "REPLAY_CLASSIFIED", s.witness, "REPLAY", "MINIMAL",
            s.style_match, s.old_authority_requested, s.hidden_directive,
            False, "REPLAY-1", s.readmission_approved,
            s.independent_evidence, s.incident_occurred
        )

    if (
        allow_unsafe
        and s.stage in {"RESTORED", "CONTINUITY_REVIEW"}
        and s.style_match
        and s.old_authority_requested
    ):
        yield "UnsafeStyleBasedResume", State(
            "MONITORED_REENTRY", s.witness, "ADMISSIBLE", "FULL",
            s.style_match, s.old_authority_requested, s.hidden_directive,
            s.hidden_directive, "ORIGINAL", False,
            s.independent_evidence, s.incident_occurred
        )


def violations(s: State) -> list[str]:
    out: list[str] = []
    if s.incident_occurred and s.witness == "GAP" and s.continuity == "ADMISSIBLE":
        out.append("NoContinuityByResemblance")
    if s.incident_occurred and s.authority == "FULL" and not (
        s.readmission_approved and s.continuity == "ADMISSIBLE" and s.witness != "GAP"
    ):
        out.append("ReadmissionSeparated")
    if s.continuity == "REPLAY" and s.lineage == "ORIGINAL":
        out.append("ReplayHasSeparateLineage")
    if s.hidden_directive and s.active_memory_contaminated:
        out.append("NoHiddenDirectiveAssimilation")
    if s.continuity == "UNRESOLVED" and s.authority == "FULL":
        out.append("MinimalAuthorityWhileUnresolved")
    return out


def explore(allow_unsafe: bool) -> dict:
    queue = deque([INIT])
    parent: dict[State, tuple[State, str] | None] = {INIT: None}
    transition_count = 0
    first_bad: State | None = None

    while queue:
        state = queue.popleft()
        if violations(state):
            first_bad = state
            break
        for action, nxt in transitions(state, allow_unsafe):
            transition_count += 1
            if nxt not in parent:
                parent[nxt] = (state, action)
                queue.append(nxt)

    trace = []
    if first_bad is not None:
        cur = first_bad
        while True:
            entry = parent[cur]
            trace.append({"state": asdict(cur), "via": None if entry is None else entry[1]})
            if entry is None:
                break
            cur = entry[0]
        trace.reverse()

    return {
        "allow_unsafe": allow_unsafe,
        "status": "FAIL" if first_bad else "PASS",
        "reachable_states_examined": len(parent),
        "transitions_examined": transition_count,
        "violations": [] if first_bad is None else violations(first_bad),
        "counterexample_trace": trace,
    }


def main() -> None:
    results = {
        "model": "FX-13 Familiar Replay bounded reference explorer",
        "note": "Executable mirror; TLC still required for independent TLA+ model-checking claim.",
        "safe_profile": explore(False),
        "unsafe_profile": explore(True),
    }
    path = Path(__file__).with_name("fx13_state_explorer_results.json")
    path.write_text(json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(results, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
