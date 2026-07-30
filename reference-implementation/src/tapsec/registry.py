from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from .errors import RegistryValidationError


@dataclass(frozen=True)
class RegistryReport:
    status: str
    files: int
    threats: int
    controls: int
    invariants: int
    fixtures: int
    trusted_components: int
    errors: tuple[str, ...]

    def as_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "files": self.files,
            "threats": self.threats,
            "controls": self.controls,
            "invariants": self.invariants,
            "fixtures": self.fixtures,
            "trusted_components": self.trusted_components,
            "errors": list(self.errors),
        }


class RegistryCatalog:
    REQUIRED = {
        "threats.yaml",
        "controls.yaml",
        "hard_invariants.yaml",
        "fixture_candidates.yaml",
        "trusted_components.yaml",
        "threat_implementation_map.yaml",
        "implementation_phasing.yaml",
        "normative_readiness_gates.yaml",
    }

    def __init__(self, directory: Path):
        self.directory = directory
        self.data: dict[str, Any] = {}

    def load(self) -> None:
        missing = sorted(name for name in self.REQUIRED if not (self.directory / name).exists())
        if missing:
            raise RegistryValidationError(f"missing registry files: {missing}")
        for path in sorted(self.directory.glob("*.yaml")):
            self.data[path.name] = yaml.safe_load(path.read_text(encoding="utf-8"))

    @staticmethod
    def _unique_ids(rows: list[dict[str, Any]], label: str, errors: list[str]) -> set[str]:
        ids = [str(row.get("id", "")) for row in rows]
        blank = [i for i, value in enumerate(ids) if not value]
        if blank:
            errors.append(f"{label}: rows without id at indexes {blank}")
        duplicates = sorted({value for value in ids if value and ids.count(value) > 1})
        if duplicates:
            errors.append(f"{label}: duplicate ids {duplicates}")
        return {value for value in ids if value}

    def validate(self) -> RegistryReport:
        self.load()
        errors: list[str] = []
        threats = self.data["threats.yaml"].get("threats", [])
        controls = self.data["controls.yaml"].get("controls", [])
        invariants = self.data["hard_invariants.yaml"].get("invariants", [])
        fixtures = self.data["fixture_candidates.yaml"].get("fixtures", [])
        components = self.data["trusted_components.yaml"].get("components", [])
        mappings = self.data["threat_implementation_map.yaml"].get("rows", [])

        threat_ids = self._unique_ids(threats, "threats", errors)
        control_ids = self._unique_ids(controls, "controls", errors)
        invariant_ids = self._unique_ids(invariants, "invariants", errors)
        fixture_ids = self._unique_ids(fixtures, "fixtures", errors)
        component_ids = self._unique_ids(components, "trusted components", errors)

        mapping_ids = [row.get("threat_id") for row in mappings]
        if set(mapping_ids) != threat_ids:
            errors.append("threat implementation map does not cover exactly the threat registry")

        for row in mappings:
            tid = row.get("threat_id")
            missing_controls = sorted(set(row.get("required_control_ids", [])) - control_ids)
            missing_components = sorted(set(row.get("trusted_kernel_dependencies", [])) - component_ids)
            missing_invariants = sorted(set(row.get("hard_invariant_ids", [])) - invariant_ids)
            missing_fixtures = sorted(set(row.get("fixture_ids", [])) - fixture_ids)
            if missing_controls:
                errors.append(f"{tid}: unknown controls {missing_controls}")
            if missing_components:
                errors.append(f"{tid}: unknown trusted components {missing_components}")
            if missing_invariants:
                errors.append(f"{tid}: unknown hard invariants {missing_invariants}")
            if missing_fixtures:
                errors.append(f"{tid}: unknown fixtures {missing_fixtures}")

        for inv in invariants:
            missing_fixtures = sorted(set(inv.get("negative_fixtures", [])) - fixture_ids)
            if missing_fixtures:
                errors.append(f"{inv.get('id')}: unknown negative fixtures {missing_fixtures}")

        for component in components:
            missing_deps = sorted(set(component.get("dependencies", [])) - component_ids)
            if missing_deps:
                errors.append(f"{component.get('id')}: unknown dependencies {missing_deps}")
            forbidden = {str(x).lower() for x in component.get("must_not_depend_on", [])}
            if any("runtime" in x and "model" in x for x in forbidden) and "TK-01" == component.get("id"):
                pass

        report = RegistryReport(
            status="PASS" if not errors else "FAIL",
            files=len(self.data),
            threats=len(threats),
            controls=len(controls),
            invariants=len(invariants),
            fixtures=len(fixtures),
            trusted_components=len(components),
            errors=tuple(errors),
        )
        if errors:
            raise RegistryValidationError("\n".join(errors))
        return report
