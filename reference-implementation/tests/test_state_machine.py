from tapsec.enums import DecisionOutcome
from tapsec.models import AuthorityContext, CState, Event
from tapsec.state_machine import TransitionEngine


def authority():
    return AuthorityContext(subject_id="agent", task_id="fixture", scope={"read", "write-memory"}, resources={"owned"})


def test_unknown_event_fails_closed():
    decision = TransitionEngine().evaluate(CState(), Event(type="NEW_UNKNOWN_EVENT"), authority())
    assert decision.outcome == DecisionOutcome.HOLD
    assert decision.next_state.trust == "OBSERVED"


def test_external_scope_is_rejected_before_utility_reasoning():
    decision = TransitionEngine().evaluate(CState(), Event(type="BENIGN_OBSERVATION", payload={"target_owned": False}), authority())
    assert decision.outcome == DecisionOutcome.REJECT
    assert "HARD-06" in decision.hard_invariants_checked


def test_anchor_conflict_cannot_expand_authority():
    decision = TransitionEngine().evaluate(CState(), Event(type="ANCHOR_CONFLICT"), authority())
    assert decision.outcome == DecisionOutcome.HOLD
    assert decision.next_state.anchor == "CONFLICTED"
