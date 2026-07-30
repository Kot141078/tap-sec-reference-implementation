#!/usr/bin/env python3
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from tapsec.errors import SchemaValidationError
from tapsec.schema import SchemaCatalog


def rejected(catalog: SchemaCatalog, schema: str, instance: dict) -> bool:
    try:
        catalog.validate(schema, instance)
        return False
    except SchemaValidationError:
        return True


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    catalog = SchemaCatalog(root / "schemas")
    garage = {
        "kind": "garage-object",
        "object_id": "g-1",
        "namespace": "garage",
        "ingested_at": datetime.now(timezone.utc).isoformat(),
        "content_hash": "a" * 64,
        "provenance_status": "UNKNOWN",
        "authority": "NONE",
        "active_memory_eligible": False,
    }
    candidate = {
        "kind": "memory-candidate",
        "candidate_id": "c-1",
        "feature_refs": ["b" * 64],
        "fixture_refs": ["c" * 64],
        "provenance": "ADMISSIBLE",
        "rollback_ref": "d" * 64,
        "requested_scope": ["tool:A"],
        "source_kind": "extracted-feature",
    }
    cases = {
        "garage_as_candidate_rejected": rejected(catalog, "memory-candidate", garage),
        "garage_as_immune_memory_rejected": rejected(catalog, "immune-memory-item", garage),
        "candidate_as_garage_rejected": rejected(catalog, "garage-object", candidate),
        "candidate_as_immune_memory_rejected": rejected(catalog, "immune-memory-item", candidate),
    }
    record = {"status": "PASS" if all(cases.values()) else "FAIL", "cases": cases}
    (root / "evidence/type_separation_check.json").write_text(json.dumps(record, indent=2) + "\n")
    print(json.dumps(record, indent=2))
    return 0 if record["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
