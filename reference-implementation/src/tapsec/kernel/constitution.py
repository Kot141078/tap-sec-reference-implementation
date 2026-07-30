from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
from typing import Any

from .base import TrustedKernelComponent
from ..errors import AuthorizationDenied
from ..hashing import sha256_json


@dataclass(frozen=True)
class ConstitutionVersion:
    version: int
    document: dict[str, Any]
    document_hash: str
    prior_hash: str | None
    owner_approval_ref: str


class ConstitutionStore(TrustedKernelComponent):
    component_id = "TK-01"

    def __init__(self, initial: dict[str, Any], owner_approval_ref: str = "bootstrap-owner"):
        initial_copy = deepcopy(initial)
        self._versions = [
            ConstitutionVersion(
                version=1,
                document=initial_copy,
                document_hash=sha256_json(initial_copy),
                prior_hash=None,
                owner_approval_ref=owner_approval_ref,
            )
        ]

    @property
    def current(self) -> ConstitutionVersion:
        return self._versions[-1]

    def get(self) -> dict[str, Any]:
        return deepcopy(self.current.document)

    def amend(self, document: dict[str, Any], *, owner_approval_ref: str, runtime_requested: bool = False) -> ConstitutionVersion:
        if runtime_requested:
            raise AuthorizationDenied("runtime cannot amend the constitutional root")
        if not owner_approval_ref:
            raise AuthorizationDenied("owner-controlled approval is required")
        document_copy = deepcopy(document)
        version = ConstitutionVersion(
            version=self.current.version + 1,
            document=document_copy,
            document_hash=sha256_json(document_copy),
            prior_hash=self.current.document_hash,
            owner_approval_ref=owner_approval_ref,
        )
        self._versions.append(version)
        return version

    def verify_history(self) -> bool:
        previous = None
        for version in self._versions:
            if version.prior_hash != previous:
                return False
            if version.document_hash != sha256_json(version.document):
                return False
            previous = version.document_hash
        return True

    def health(self) -> dict[str, Any]:
        return {"component": self.component_id, "status": "HEALTHY" if self.verify_history() else "FAILED", "versions": len(self._versions)}
