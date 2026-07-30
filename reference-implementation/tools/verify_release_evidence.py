#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from tapsec.kernel.release import ReviewReleaseAdmissionGate
from tapsec.kernel.time import TrustedTimeInterface
from tapsec.kernel.witness import WitnessSequencer
from tapsec.hashing import sha256_file


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=".")
    parser.add_argument("--evidence", default="evidence/RELEASE_EVIDENCE.json")
    parser.add_argument("--output", default="evidence/RELEASE_EVIDENCE_VERIFICATION.json")
    args = parser.parse_args()
    root = Path(args.root).resolve()
    evidence_path = (root / args.evidence).resolve()
    output = (root / args.output).resolve()
    evidence = json.loads(evidence_path.read_text())
    witness = WitnessSequencer(TrustedTimeInterface())
    gate = ReviewReleaseAdmissionGate(witness)
    record = {
        "verified_at": datetime.now(timezone.utc).isoformat(),
        "evidence_path": evidence_path.relative_to(root).as_posix(),
        "evidence_sha256": sha256_file(evidence_path),
        "status": "STARTED",
    }
    try:
        gate.verify_current_results(root, evidence)
        record.update({"status": "PASS", "witness_root": witness.root_hash})
        code = 0
    except Exception as exc:
        record.update({"status": "FAIL", "error": f"{type(exc).__name__}: {exc}", "witness_root": witness.root_hash})
        code = 1
    output.write_text(json.dumps(record, indent=2) + "\n")
    print(json.dumps(record, indent=2))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
