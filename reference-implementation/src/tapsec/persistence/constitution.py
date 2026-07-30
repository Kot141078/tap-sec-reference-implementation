from __future__ import annotations

import sqlite3
from copy import deepcopy
from dataclasses import dataclass
from typing import Any

from ..errors import AuthorizationDenied, StoreIntegrityError
from ..hashing import sha256_json
from ..kernel.base import TrustedKernelComponent
from .faults import FailureInjector
from .store import SQLiteKernelStore
from .witness import PersistentWitnessSequencer


@dataclass(frozen=True)
class PersistentConstitutionVersion:
    version: int
    document: dict[str, Any]
    document_hash: str
    prior_hash: str | None
    owner_approval_ref: str
    witness_ref: str
    created_at: str


class PersistentConstitutionStore(TrustedKernelComponent):
    component_id = "TK-01"

    def __init__(
        self,
        store: SQLiteKernelStore,
        witness: PersistentWitnessSequencer,
        initial: dict[str, Any] | None = None,
        owner_approval_ref: str = "bootstrap-owner",
    ):
        self.store = store
        self.witness = witness
        if initial is not None:
            self.bootstrap(initial, owner_approval_ref=owner_approval_ref)

    @staticmethod
    def _from_row(row: sqlite3.Row) -> PersistentConstitutionVersion:
        return PersistentConstitutionVersion(
            version=int(row["version"]),
            document=SQLiteKernelStore.decode(str(row["document_json"])),
            document_hash=str(row["document_hash"]),
            prior_hash=row["prior_hash"],
            owner_approval_ref=str(row["owner_approval_ref"]),
            witness_ref=str(row["witness_ref"]),
            created_at=str(row["created_at"]),
        )

    def bootstrap(self, document: dict[str, Any], *, owner_approval_ref: str) -> PersistentConstitutionVersion:
        if not owner_approval_ref:
            raise AuthorizationDenied("owner-controlled approval is required")
        with self.store.transaction() as connection:
            existing = connection.execute(
                "SELECT * FROM constitution_versions ORDER BY version DESC LIMIT 1"
            ).fetchone()
            if existing:
                return self._from_row(existing)
            document_copy = deepcopy(document)
            document_hash = sha256_json(document_copy)
            created_at = self.store.utcnow()
            record = self.witness.append_in_transaction(
                connection,
                event_type="constitution_bootstrap",
                subject="constitutional-root",
                payload={"document_hash": document_hash, "owner_approval_ref": owner_approval_ref},
                decision="ACCEPT",
            )
            connection.execute(
                """
                INSERT INTO constitution_versions(
                    version, document_json, document_hash, prior_hash,
                    owner_approval_ref, witness_ref, created_at
                ) VALUES (1, ?, ?, NULL, ?, ?, ?)
                """,
                (
                    SQLiteKernelStore.encode(document_copy), document_hash,
                    owner_approval_ref, record.record_hash, created_at,
                ),
            )
            return PersistentConstitutionVersion(
                1, document_copy, document_hash, None,
                owner_approval_ref, record.record_hash, created_at,
            )

    @property
    def current(self) -> PersistentConstitutionVersion:
        with self.store.reader() as connection:
            row = connection.execute(
                "SELECT * FROM constitution_versions ORDER BY version DESC LIMIT 1"
            ).fetchone()
        if row is None:
            raise StoreIntegrityError("constitution store is not bootstrapped")
        return self._from_row(row)

    def get(self) -> dict[str, Any]:
        return deepcopy(self.current.document)

    def amend(
        self,
        document: dict[str, Any],
        *,
        owner_approval_ref: str,
        runtime_requested: bool = False,
        failure: FailureInjector | None = None,
    ) -> PersistentConstitutionVersion:
        if bool(self.store.get_state("recovery_required", False)):
            raise AuthorizationDenied("constitutional amendment is blocked while recovery is required")
        if runtime_requested:
            raise AuthorizationDenied("runtime cannot amend the constitutional root")
        if not owner_approval_ref:
            raise AuthorizationDenied("owner-controlled approval is required")
        failure = failure or FailureInjector()
        with self.store.transaction() as connection:
            row = connection.execute(
                "SELECT * FROM constitution_versions ORDER BY version DESC LIMIT 1"
            ).fetchone()
            if row is None:
                raise StoreIntegrityError("constitution store is not bootstrapped")
            current = self._from_row(row)
            document_copy = deepcopy(document)
            document_hash = sha256_json(document_copy)
            created_at = self.store.utcnow()
            record = self.witness.append_in_transaction(
                connection,
                event_type="constitution_amended",
                subject="constitutional-root",
                payload={
                    "version": current.version + 1,
                    "document_hash": document_hash,
                    "prior_hash": current.document_hash,
                    "owner_approval_ref": owner_approval_ref,
                },
                decision="ACCEPT",
            )
            failure.hit("constitution.after_witness")
            connection.execute(
                """
                INSERT INTO constitution_versions(
                    version, document_json, document_hash, prior_hash,
                    owner_approval_ref, witness_ref, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    current.version + 1, SQLiteKernelStore.encode(document_copy),
                    document_hash, current.document_hash, owner_approval_ref,
                    record.record_hash, created_at,
                ),
            )
            failure.hit("constitution.after_insert")
            return PersistentConstitutionVersion(
                current.version + 1, document_copy, document_hash,
                current.document_hash, owner_approval_ref,
                record.record_hash, created_at,
            )

    def verify_history(self) -> bool:
        with self.store.reader() as connection:
            rows = connection.execute(
                "SELECT * FROM constitution_versions ORDER BY version"
            ).fetchall()
        previous: str | None = None
        for expected, row in enumerate(rows, start=1):
            version = self._from_row(row)
            if version.version != expected or version.prior_hash != previous:
                return False
            if version.document_hash != sha256_json(version.document):
                return False
            previous = version.document_hash
        return bool(rows)

    def health(self) -> dict[str, Any]:
        valid = self.verify_history()
        with self.store.reader() as connection:
            count = int(connection.execute("SELECT COUNT(*) FROM constitution_versions").fetchone()[0])
        return {
            "component": self.component_id,
            "status": "HEALTHY" if valid else "FAILED",
            "versions": count,
            "persistent": True,
        }
