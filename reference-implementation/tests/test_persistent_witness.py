from __future__ import annotations

import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest

from tapsec.errors import WitnessGapError
from tapsec.persistence import PersistentKernel


def test_witness_survives_restart_and_sequences_are_contiguous(tmp_path):
    db = tmp_path / "kernel.db"
    kernel = PersistentKernel(db)
    kernel.witness.append(event_type="alpha", subject="test", payload={"n": 1}, decision="ACCEPT")
    root = kernel.witness.root_hash
    count = len(kernel.witness.records)
    kernel.close()

    restarted = PersistentKernel(db)
    assert restarted.witness.verify()
    assert len(restarted.witness.records) > count
    assert root in {record.prior_witness_hash for record in restarted.witness.records}
    assert [record.sequence for record in restarted.witness.records] == list(range(len(restarted.witness.records)))
    restarted.close()


def test_append_only_triggers_reject_update_and_delete(tmp_path):
    db = tmp_path / "kernel.db"
    kernel = PersistentKernel(db)
    kernel.witness.append(event_type="alpha", subject="test", payload={"n": 1}, decision="ACCEPT")
    kernel.close()

    connection = sqlite3.connect(db)
    try:
        with pytest.raises(sqlite3.DatabaseError):
            connection.execute("UPDATE witness_records SET decision='REJECT' WHERE sequence=0")
        with pytest.raises(sqlite3.DatabaseError):
            connection.execute("DELETE FROM witness_records WHERE sequence=0")
    finally:
        connection.close()


def test_raw_file_domain_tamper_is_detected_and_blocks_append(tmp_path):
    db = tmp_path / "kernel.db"
    kernel = PersistentKernel(db)
    kernel.witness.append(event_type="alpha", subject="test", payload={"n": 1}, decision="ACCEPT")
    kernel.close()

    connection = sqlite3.connect(db)
    try:
        connection.execute("DROP TRIGGER witness_no_update")
        connection.execute("UPDATE witness_records SET payload_json='{}' WHERE sequence=0")
        connection.commit()
    finally:
        connection.close()

    compromised = PersistentKernel(db)
    assert compromised.recovery_report.status == "FAIL_CLOSED"
    assert compromised.recovery_required
    with pytest.raises(WitnessGapError):
        compromised.witness.append(
            event_type="should-not-append",
            subject="test",
            payload={},
            decision="ACCEPT",
        )
    compromised.close()


def test_concurrent_appends_are_serialized_without_gaps(tmp_path):
    kernel = PersistentKernel(tmp_path / "kernel.db")
    before = len(kernel.witness.records)

    def append(index: int) -> None:
        kernel.witness.append(
            event_type="concurrent",
            subject="thread",
            payload={"index": index},
            decision="ACCEPT",
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(append, range(32)))

    assert kernel.witness.verify()
    records = kernel.witness.records
    assert len(records) == before + 32
    assert [record.sequence for record in records] == list(range(len(records)))
    kernel.close()
