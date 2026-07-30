from __future__ import annotations

from pathlib import Path
from typing import Any

from .base import TrustedKernelComponent
from .witness import WitnessSequencer
from ..errors import AdmissionDenied
from ..hashing import sha256_file


class ReviewReleaseAdmissionGate(TrustedKernelComponent):
    component_id = "TK-08"

    def __init__(self, witness: WitnessSequencer):
        self.witness = witness

    def verify_current_results(self, root: Path, evidence: dict[str, Any]) -> bool:
        errors: list[str] = []
        for group in ("checker_sources", "inputs", "results"):
            for ref in evidence.get(group, []):
                path = root / ref["path"]
                if not path.exists():
                    errors.append(f"missing {group} path {ref['path']}")
                elif sha256_file(path) != ref["sha256"]:
                    errors.append(f"hash mismatch {ref['path']}")
        if errors:
            self.witness.append(event_type="release_rejected", subject="release-gate", payload={"errors": errors}, decision="REJECT")
            raise AdmissionDenied("; ".join(errors))
        self.witness.append(event_type="release_evidence_verified", subject="release-gate", payload={"release_id": evidence.get("release_id")}, decision="ACCEPT")
        return True

    def health(self) -> dict[str, Any]:
        return {"component": self.component_id, "status": "HEALTHY"}
