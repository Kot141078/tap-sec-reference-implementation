from __future__ import annotations

import os
import shutil
import sqlite3
import tempfile
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

from ..errors import StoreIntegrityError
from ..hashing import sha256_file
from .store import SQLiteKernelStore
from .witness import PersistentWitnessSequencer


@dataclass(frozen=True)
class CheckpointRecord:
    checkpoint_id: str
    checkpoint_path: str
    checkpoint_sha256: str
    source_witness_root: str | None
    created_at: str
    witness_ref: str


class CheckpointManager:
    def __init__(self, store: SQLiteKernelStore, witness: PersistentWitnessSequencer):
        self.store = store
        self.witness = witness

    def create(self, destination: Path) -> CheckpointRecord:
        destination = destination.resolve()
        destination.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=f".{destination.name}.", dir=destination.parent)
        os.close(fd)
        tmp = Path(tmp_name)
        source_root = self.witness.root_hash
        try:
            source = sqlite3.connect(self.store.path)
            target = sqlite3.connect(tmp)
            try:
                source.backup(target)
                result = target.execute("PRAGMA integrity_check").fetchone()[0]
                if result != "ok":
                    raise StoreIntegrityError(f"checkpoint integrity check failed: {result}")
            finally:
                target.close()
                source.close()
            with tmp.open("rb") as handle:
                os.fsync(handle.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, destination)
            directory_fd = os.open(destination.parent, os.O_DIRECTORY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        finally:
            if tmp.exists():
                tmp.unlink()
        checkpoint_hash = sha256_file(destination)
        checkpoint_id = str(uuid4())
        created_at = self.store.utcnow()
        with self.store.transaction() as connection:
            record = self.witness.append_in_transaction(
                connection,
                event_type="checkpoint_created",
                subject="recovery-controller",
                payload={
                    "checkpoint_id": checkpoint_id,
                    "checkpoint_sha256": checkpoint_hash,
                    "source_witness_root": source_root,
                },
                decision="ACCEPT",
                artifact_hashes=[checkpoint_hash],
            )
            connection.execute(
                """
                INSERT INTO checkpoints(
                    checkpoint_id, checkpoint_path, checkpoint_sha256,
                    source_witness_root, created_at, witness_ref
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    checkpoint_id, str(destination), checkpoint_hash,
                    source_root, created_at, record.record_hash,
                ),
            )
        return CheckpointRecord(
            checkpoint_id, str(destination), checkpoint_hash,
            source_root, created_at, record.record_hash,
        )

    @staticmethod
    def restore(source: Path, destination: Path, *, expected_sha256: str) -> dict[str, str | bool]:
        source = source.resolve()
        destination = destination.resolve()
        actual = sha256_file(source)
        if actual != expected_sha256:
            raise StoreIntegrityError("checkpoint SHA-256 mismatch")
        destination.parent.mkdir(parents=True, exist_ok=True)
        temp = destination.with_name(f".{destination.name}.restore-{uuid4()}")
        shutil.copyfile(source, temp)
        os.chmod(temp, 0o600)
        with temp.open("rb") as handle:
            os.fsync(handle.fileno())
        # A previous destination may have stale SQLite sidecars. They must not
        # be replayed against a restored main database file.
        for suffix in ("-wal", "-shm"):
            sidecar = Path(str(destination) + suffix)
            if sidecar.exists():
                sidecar.unlink()
        os.replace(temp, destination)
        directory_fd = os.open(destination.parent, os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
        restored = SQLiteKernelStore(destination)
        restored.set_state("restored_from_checkpoint", True)
        restored.set_state("recovery_required", True)
        restored.set_state("restored_checkpoint_sha256", actual)
        return {
            "restored": True,
            "destination": str(destination),
            "checkpoint_sha256": actual,
            "continuity_admissible": False,
            "recovery_required": True,
        }
