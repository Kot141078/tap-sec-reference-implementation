#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from pathlib import Path

from tapsec.host.fixtures import M3FixtureRunner


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path("."))
    parser.add_argument("--fixtures", type=Path, default=Path("fixtures/m3/safe"))
    parser.add_argument("--output", type=Path, default=Path("evidence/m3_fixture_results.json"))
    args = parser.parse_args()
    root = args.root.resolve()
    runner = M3FixtureRunner(root)
    result = runner.run_directory((root / args.fixtures).resolve() if not args.fixtures.is_absolute() else args.fixtures)
    output = (root / args.output).resolve() if not args.output.is_absolute() else args.output
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"status": result["status"], "fixture_count": result["fixture_count"], "passed": result["passed"], "failed": result["failed"]}, indent=2))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
