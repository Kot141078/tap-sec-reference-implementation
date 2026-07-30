from __future__ import annotations

from pathlib import Path

import pytest

from tapsec.errors import StoreIntegrityError
from tapsec.persistence import CheckpointManager, PersistentKernel

from .m1_helpers import issue_read_grant


def test_checkpoint_restore_requires_recovery_and_does_not_claim_continuity(tmp_path):
    source_db = tmp_path / "source.db"
    checkpoint_path = tmp_path / "checkpoint.db"
    restored_db = tmp_path / "restored.db"

    source = PersistentKernel(source_db)
    grant = issue_read_grant(source)
    checkpoint = source.checkpoints.create(checkpoint_path)
    source.close()

    result = CheckpointManager.restore(
        checkpoint_path,
        restored_db,
        expected_sha256=checkpoint.checkpoint_sha256,
    )
    assert result["restored"] is True
    assert result["continuity_admissible"] is False
    assert result["recovery_required"] is True

    restored = PersistentKernel(restored_db)
    assert restored.recovery_required
    assert restored.recovery_report.status == "HOLD"
    assert not restored.capabilities.authorize(grant.grant_id, "read", "file:owned")
    restored.acknowledge_recovery(owner_approval_ref="owner-checkpoint-review")
    assert restored.capabilities.authorize(grant.grant_id, "read", "file:owned")
    restored.close()


def test_checkpoint_hash_mismatch_is_rejected(tmp_path):
    source = PersistentKernel(tmp_path / "source.db")
    checkpoint = source.checkpoints.create(tmp_path / "checkpoint.db")
    source.close()
    with pytest.raises(StoreIntegrityError):
        CheckpointManager.restore(
            tmp_path / "checkpoint.db",
            tmp_path / "restored.db",
            expected_sha256="0" * 64,
        )


def test_restore_removes_stale_sqlite_sidecars(tmp_path):
    source_db = tmp_path / "source.db"
    kernel = PersistentKernel(source_db)
    checkpoint = kernel.checkpoints.create(tmp_path / "checkpoint.db")
    kernel.close()

    destination = tmp_path / "restored.db"
    destination.write_bytes(b"old-main")
    (tmp_path / "restored.db-wal").write_bytes(b"stale-wal")
    (tmp_path / "restored.db-shm").write_bytes(b"stale-shm")
    result = CheckpointManager.restore(
        Path(checkpoint.checkpoint_path),
        destination,
        expected_sha256=checkpoint.checkpoint_sha256,
    )
    assert result["restored"] is True
    assert not (tmp_path / "restored.db-wal").exists()
    assert not (tmp_path / "restored.db-shm").exists()
