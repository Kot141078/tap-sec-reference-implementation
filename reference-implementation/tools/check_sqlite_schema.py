#!/usr/bin/env python3
from __future__ import annotations

import json
import tempfile
from pathlib import Path

from tapsec.persistence import SQLiteKernelStore

REQUIRED_TABLES = {
    "schema_meta", "kernel_state", "kernel_sessions", "witness_records",
    "constitution_versions", "capability_epochs", "capability_grants",
    "capability_revocations", "emergency_events", "garage_objects", "extracted_features",
    "synthetic_fixtures", "memory_commit_intents", "memory_items",
    "memory_item_events", "recovery_reports", "checkpoints", "emergency_events",
}


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="tapsec-m1-schema-") as td:
        store = SQLiteKernelStore(Path(td) / "kernel.db")
        integrity = store.integrity_check()
        with store.reader() as connection:
            tables = sorted(
                str(row[0]) for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
                )
            )
            triggers = sorted(
                str(row[0]) for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='trigger'"
                )
            )
            meta = {
                str(row[0]): str(row[1])
                for row in connection.execute("SELECT key, value FROM schema_meta ORDER BY key")
            }
        cases = {
            "integrity_pass": integrity["status"] == "PASS",
            "required_tables_present": REQUIRED_TABLES.issubset(set(tables)),
            "schema_hash_pinned": len(meta.get("schema_sha256", "")) == 64,
            "schema_version_pinned": meta.get("schema_version") == "1",
            "append_only_triggers_present": len(triggers) >= 20,
            "wal_mode": integrity.get("journal_mode") == "WAL",
            "full_sync": integrity.get("synchronous") == "FULL",
        }
    record = {
        "status": "PASS" if all(cases.values()) else "FAIL",
        "cases": cases,
        "tables": tables,
        "triggers": triggers,
        "schema_meta": meta,
        "integrity": integrity,
    }
    output = Path("evidence/sqlite_schema_check.json")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(record, indent=2))
    return 0 if record["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
