#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

URL = "https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar"
EXPECTED_SHA1 = "bee4a54f3ee3d4afc347c3240ec2d9e93b075104"


def digest(path: Path, algorithm: str) -> str:
    h = hashlib.new(algorithm)
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default="tools/cache/tla2tools-v1.7.4.jar")
    parser.add_argument("--record", default="evidence/tla2tools_fetch_record.json")
    args = parser.parse_args()
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    record_path = Path(args.record)
    record_path.parent.mkdir(parents=True, exist_ok=True)
    record = {
        "tool": "tla2tools.jar",
        "version": "1.7.4",
        "official_url": URL,
        "expected_sha1": EXPECTED_SHA1,
        "attempted_at": datetime.now(timezone.utc).isoformat(),
        "status": "STARTED",
    }
    try:
        request = urllib.request.Request(URL, headers={"User-Agent": "tap-sec-reference/0.1"})
        with urllib.request.urlopen(request, timeout=60) as response, output.open("wb") as handle:
            while chunk := response.read(1024 * 1024):
                handle.write(chunk)
        actual_sha1 = digest(output, "sha1")
        record.update({"actual_sha1": actual_sha1, "actual_sha256": digest(output, "sha256"), "bytes": output.stat().st_size})
        if actual_sha1 != EXPECTED_SHA1:
            output.unlink(missing_ok=True)
            record["status"] = "REJECTED_CHECKSUM_MISMATCH"
            record_path.write_text(json.dumps(record, indent=2) + "\n")
            raise SystemExit("checksum mismatch; downloaded tool rejected")
        record["status"] = "VERIFIED"
        record_path.write_text(json.dumps(record, indent=2) + "\n")
        print(json.dumps(record, indent=2))
        return 0
    except Exception as exc:
        record.update({"status": "BLOCKED_DOWNLOAD_FAILED", "error": f"{type(exc).__name__}: {exc}"})
        record_path.write_text(json.dumps(record, indent=2) + "\n")
        print(json.dumps(record, indent=2))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
