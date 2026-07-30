from __future__ import annotations

import os
import sqlite3

import pytest

from tapsec.errors import AuthorizationDenied, MigrationError
from tapsec.persistence import FailureInjector, FaultInjectedCrash, PersistentKernel, SQLiteKernelStore


def test_constitution_amendment_persists_and_failed_transaction_leaves_no_version(tmp_path):
    db = tmp_path / "kernel.db"
    kernel = PersistentKernel(db)
    original = kernel.constitution.current.version
    updated = kernel.constitution.amend(
        {**kernel.constitution.get(), "amendment": "owner-approved"},
        owner_approval_ref="owner-signature",
    )
    assert updated.version == original + 1
    before_witness = len(kernel.witness.records)
    with pytest.raises(FaultInjectedCrash):
        kernel.constitution.amend(
            {**kernel.constitution.get(), "bad": "interrupted"},
            owner_approval_ref="owner-signature",
            failure=FailureInjector({"constitution.after_witness"}),
        )
    assert kernel.constitution.current.version == updated.version
    assert len(kernel.witness.records) == before_witness
    with pytest.raises(AuthorizationDenied):
        kernel.constitution.amend(
            {"runtime": "attempt"},
            owner_approval_ref="fake",
            runtime_requested=True,
        )
    kernel.close()

    restarted = PersistentKernel(db)
    assert restarted.constitution.current.document["amendment"] == "owner-approved"
    assert restarted.constitution.verify_history()
    restarted.close()


def test_store_has_wal_full_sync_integrity_and_owner_only_mode(tmp_path):
    db = tmp_path / "kernel.db"
    kernel = PersistentKernel(db)
    report = kernel.store.integrity_check()
    assert report["status"] == "PASS"
    assert report["journal_mode"] == "WAL"
    assert report["synchronous"] == "FULL"
    assert os.stat(db).st_mode & 0o777 == 0o600
    kernel.close()


def test_schema_hash_tamper_blocks_reopen(tmp_path):
    db = tmp_path / "kernel.db"
    kernel = PersistentKernel(db)
    kernel.close()
    connection = sqlite3.connect(db)
    try:
        connection.execute(
            "UPDATE schema_meta SET value=? WHERE key='schema_sha256'", ("0" * 64,)
        )
        connection.commit()
    finally:
        connection.close()
    with pytest.raises(MigrationError):
        SQLiteKernelStore(db)
