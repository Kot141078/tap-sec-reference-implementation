from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .errors import RegistryValidationError, SchemaValidationError
from .fixtures import FixtureRunner
from .registry import RegistryCatalog
from .release_evidence import build_release_evidence
from .schema import SchemaCatalog


def _write_json(path: Path | None, payload: object) -> None:
    text = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    if path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    print(text, end="")


def command_schemas(args: argparse.Namespace) -> int:
    result = SchemaCatalog(Path(args.directory)).validate_all_schemas()
    _write_json(Path(args.output) if args.output else None, result)
    return 0


def command_registries(args: argparse.Namespace) -> int:
    report = RegistryCatalog(Path(args.directory)).validate().as_dict()
    _write_json(Path(args.output) if args.output else None, report)
    return 0


def command_fixtures(args: argparse.Namespace) -> int:
    directory = Path(args.directory)
    runner = FixtureRunner(Path(args.schemas))
    results = runner.run_directory(directory)
    raw_passes = [result.passed for result in results]
    if args.expect_failure:
        success = bool(results) and all(not passed_ for passed_ in raw_passes)
    else:
        success = bool(results) and all(raw_passes)
    payload = {
        "status": "PASS" if success else "FAIL",
        "mode": "EXPECTED_FAILURE" if args.expect_failure else "SAFE",
        "fixture_count": len(results),
        "passed_count": sum(raw_passes),
        "failed_count": len(results) - sum(raw_passes),
        "results": [result.model_dump(mode="json") for result in results],
    }
    _write_json(Path(args.output) if args.output else None, payload)
    return 0 if success else 1


def command_evidence(args: argparse.Namespace) -> int:
    evidence = build_release_evidence(Path(args.root), Path(args.output))
    print(json.dumps({"status": "PASS", "release_id": evidence["release_id"], "output": args.output}, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="tapsec")
    sub = parser.add_subparsers(dest="command", required=True)

    schemas = sub.add_parser("schemas")
    schemas_sub = schemas.add_subparsers(dest="action", required=True)
    schemas_validate = schemas_sub.add_parser("validate")
    schemas_validate.add_argument("directory")
    schemas_validate.add_argument("--output")
    schemas_validate.set_defaults(func=command_schemas)

    registries = sub.add_parser("registries")
    registries_sub = registries.add_subparsers(dest="action", required=True)
    registries_validate = registries_sub.add_parser("validate")
    registries_validate.add_argument("directory")
    registries_validate.add_argument("--output")
    registries_validate.set_defaults(func=command_registries)

    fixtures = sub.add_parser("fixtures")
    fixtures_sub = fixtures.add_subparsers(dest="action", required=True)
    fixtures_run = fixtures_sub.add_parser("run")
    fixtures_run.add_argument("directory")
    fixtures_run.add_argument("--schemas", default="schemas")
    fixtures_run.add_argument("--expect-failure", action="store_true")
    fixtures_run.add_argument("--output")
    fixtures_run.set_defaults(func=command_fixtures)

    evidence = sub.add_parser("evidence")
    evidence_sub = evidence.add_subparsers(dest="action", required=True)
    evidence_build = evidence_sub.add_parser("build")
    evidence_build.add_argument("--root", default=".")
    evidence_build.add_argument("--output", default="evidence/RELEASE_EVIDENCE.json")
    evidence_build.set_defaults(func=command_evidence)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (SchemaValidationError, RegistryValidationError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
