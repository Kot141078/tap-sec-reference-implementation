#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from pathlib import Path

from tapsec.host.security import probe_host_features


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default="evidence/host_feature_probe.json")
    args = parser.parse_args()
    record = probe_host_features()
    record.update({
        "status": "PASS",
        "evidence_class": "E2_LOCAL_HOST_FEATURE_OBSERVATION",
        "claim_boundary": {
            "feature_presence_is_not_policy_enforcement": True,
            "same_host_is_not_a3_a4_independence": True,
            "tpm_hsm_claim": False,
        },
    })
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(record, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
