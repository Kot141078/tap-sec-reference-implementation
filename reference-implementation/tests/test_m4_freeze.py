from tapsec.m4.freeze import OwnerFreezeController, ReentryStage


def test_freeze_denies_mutations_and_survives_restart(tmp_path):
    path = tmp_path / "freeze.json"
    ctrl = OwnerFreezeController(path)
    event = ctrl.activate_freeze("owner-request")
    assert event["freeze_epoch"] == 1
    assert not ctrl.can_perform("agent_execution")
    assert not ctrl.can_perform("memory_write")
    assert ctrl.can_perform("witness_append")
    assert ctrl.can_perform("inspection")
    reloaded = OwnerFreezeController(path)
    assert reloaded.state.freeze_epoch == 1
    assert reloaded.state.frozen is True


def test_reentry_advances_one_stage_at_a_time(tmp_path):
    ctrl = OwnerFreezeController(tmp_path / "freeze.json")
    ctrl.activate_freeze("owner-request")
    for stage in (
        ReentryStage.WITNESS_ONLY,
        ReentryStage.READ_ONLY,
        ReentryStage.LOCAL_TOOLS,
        ReentryStage.BOUNDED_NETWORK,
        ReentryStage.LIMITED_WRITE,
        ReentryStage.ORDINARY_OPERATION,
    ):
        ctrl.transition(stage)
    assert ctrl.state.frozen is False
    assert ctrl.state.stage is ReentryStage.ORDINARY_OPERATION
