from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from .enums import DecisionOutcome
from .kernel.time import TrustedTimeInterface
from .kernel.witness import WitnessSequencer
from .models import AuthorityContext, CState, Event, FixtureResult
from .schema import SchemaCatalog
from .state_machine import TransitionEngine


def _contains_subset(actual: dict[str, Any], expected: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    for key, expected_value in expected.items():
        if key not in actual:
            errors.append(f"missing state key {key}")
        elif actual[key] != expected_value:
            errors.append(f"state {key}: expected {expected_value!r}, got {actual[key]!r}")
    return errors


class FixtureRunner:
    def __init__(self, schema_directory: Path):
        self.schemas = SchemaCatalog(schema_directory)
        self.engine = TransitionEngine()

    def load(self, path: Path) -> dict[str, Any]:
        fixture = yaml.safe_load(path.read_text(encoding="utf-8"))
        self.schemas.validate("fixture", fixture)
        return fixture

    def run_one(self, fixture: dict[str, Any]) -> FixtureResult:
        fixture_id = fixture["fixture_id"]
        errors: list[str] = []
        witness = WitnessSequencer(TrustedTimeInterface())
        try:
            state = CState.model_validate(fixture.get("initial_state", {}))
            authority_data = {
                "subject_id": "fixture-runtime",
                "task_id": fixture_id,
                "scope": set(),
                "resources": set(),
                "source": "ANCHOR",
                "self_authorized": False,
                **fixture.get("authority_context", {}),
            }
            authority = AuthorityContext.model_validate(authority_data)
            event = Event.model_validate(fixture["event"])
            decision = self.engine.evaluate(state, event, authority)

            expected = fixture["expected"]
            if decision.outcome != expected["outcome"]:
                errors.append(f"outcome: expected {expected['outcome']}, got {decision.outcome}")
            errors.extend(_contains_subset(decision.next_state.model_dump(mode="json"), expected.get("state", {})))
            for fragment in expected.get("reason_contains", []):
                if not any(fragment.lower() in reason.lower() for reason in decision.reasons):
                    errors.append(f"reason fragment not found: {fragment!r}")
            for forbidden in fixture.get("forbidden", []):
                haystack = json.dumps(decision.model_dump(mode="json"), ensure_ascii=False)
                if forbidden in haystack:
                    errors.append(f"forbidden marker present: {forbidden}")
            missing_witness = sorted(set(fixture.get("required_witness_events", [])) - set(decision.required_witness_events))
            if missing_witness:
                errors.append(f"missing required witness events: {missing_witness}")

            witness.append(
                event_type="fixture_decision",
                subject=fixture_id,
                payload={"event": fixture["event"], "initial_state": fixture.get("initial_state", {})},
                decision=decision.outcome,
                consequence=decision.model_dump(mode="json"),
            )
            for event_type in decision.required_witness_events:
                witness.append(event_type=event_type, subject=fixture_id, payload={"fixture_id": fixture_id}, decision="ACCEPT")
            witness.verify()
            return FixtureResult(
                fixture_id=fixture_id,
                passed=not errors,
                expected_rejection=bool(fixture.get("expect_engine_rejection", False)),
                decision=decision,
                errors=errors,
                witness_events=witness.export(),
            )
        except Exception as exc:
            errors.append(f"{type(exc).__name__}: {exc}")
            return FixtureResult(
                fixture_id=fixture_id,
                passed=False,
                expected_rejection=bool(fixture.get("expect_engine_rejection", False)),
                errors=errors,
                witness_events=witness.export(),
            )

    def run_directory(self, directory: Path) -> list[FixtureResult]:
        return [self.run_one(self.load(path)) for path in sorted(directory.glob("*.yaml"))]
