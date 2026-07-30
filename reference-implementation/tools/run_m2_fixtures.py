#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from pathlib import Path

from tapsec.services.fixtures import M2FixtureRunner


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--fixtures", type=Path, default=Path("fixtures/m2/safe"))
    parser.add_argument("--output", type=Path, default=Path("evidence/m2_fixture_results.json"))
    args = parser.parse_args()
    root = args.root.resolve()
    fixtures = args.fixtures if args.fixtures.is_absolute() else root / args.fixtures
    output = args.output if args.output.is_absolute() else root / args.output
    result = M2FixtureRunner(root).run_directory(fixtures)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: result[k] for k in ("status", "fixture_count", "passed", "failed")}, indent=2))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
