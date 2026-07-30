from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

from .errors import SchemaValidationError


class SchemaCatalog:
    def __init__(self, directory: Path):
        self.directory = directory
        self.schemas: dict[str, dict[str, Any]] = {}
        self.validators: dict[str, Draft202012Validator] = {}
        self.load()

    def load(self) -> None:
        errors: list[str] = []
        for path in sorted(self.directory.glob("*.schema.json")):
            try:
                schema = json.loads(path.read_text(encoding="utf-8"))
                Draft202012Validator.check_schema(schema)
                key = path.name.removesuffix(".schema.json")
                self.schemas[key] = schema
                self.validators[key] = Draft202012Validator(schema, format_checker=FormatChecker())
            except Exception as exc:  # pragma: no cover - aggregated for CLI
                errors.append(f"{path}: {exc}")
        if errors:
            raise SchemaValidationError("\n".join(errors))
        if not self.schemas:
            raise SchemaValidationError(f"no schemas found in {self.directory}")

    def validate(self, schema_name: str, instance: Any) -> None:
        try:
            validator = self.validators[schema_name]
        except KeyError as exc:
            raise SchemaValidationError(f"unknown schema: {schema_name}") from exc
        errors = sorted(validator.iter_errors(instance), key=lambda e: list(e.absolute_path))
        if errors:
            messages = []
            for error in errors:
                path = "/".join(map(str, error.absolute_path)) or "$"
                messages.append(f"{path}: {error.message}")
            raise SchemaValidationError("; ".join(messages))

    def validate_all_schemas(self) -> dict[str, Any]:
        return {"status": "PASS", "schema_count": len(self.schemas), "schemas": sorted(self.schemas)}
