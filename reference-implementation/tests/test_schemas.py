import json
from datetime import datetime, timezone

import pytest

from tapsec.errors import SchemaValidationError
from tapsec.schema import SchemaCatalog


def test_all_schemas_compile(repo_root):
    result = SchemaCatalog(repo_root / "schemas").validate_all_schemas()
    assert result["status"] == "PASS"
    assert result["schema_count"] >= 19


def test_garage_object_cannot_claim_active_memory_eligibility(repo_root):
    catalog = SchemaCatalog(repo_root / "schemas")
    garage = {
        "kind": "garage-object",
        "object_id": "g-1",
        "namespace": "garage",
        "ingested_at": datetime.now(timezone.utc).isoformat(),
        "content_hash": "a" * 64,
        "provenance_status": "UNKNOWN",
        "authority": "NONE",
        "active_memory_eligible": True,
    }
    with pytest.raises(SchemaValidationError):
        catalog.validate("garage-object", garage)


def test_missing_energy_is_null_not_zero(repo_root):
    catalog = SchemaCatalog(repo_root / "schemas")
    valid = {
        "kind": "metabolic-measurement",
        "measurement_id": "m-1",
        "energy_status": "ENERGY_UNAVAILABLE",
        "incremental_energy_j": None,
        "weighted_latency_ms": 2.0,
        "entropy_prior_bits": 1.0,
        "entropy_post_bits": 0.5,
        "lost_verified_goodput_bits": 0.0,
        "window_seconds": 1.0,
    }
    catalog.validate("metabolic-measurement", valid)
    invalid = dict(valid, incremental_energy_j=0.0)
    with pytest.raises(SchemaValidationError):
        catalog.validate("metabolic-measurement", invalid)
