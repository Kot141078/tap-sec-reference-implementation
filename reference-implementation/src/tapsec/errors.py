class TapSecError(Exception):
    """Base TAP-SEC reference error."""


class SchemaValidationError(TapSecError):
    pass


class RegistryValidationError(TapSecError):
    pass


class InvariantViolation(TapSecError):
    pass


class AuthorizationDenied(TapSecError):
    pass


class WitnessGapError(TapSecError):
    pass


class AdmissionDenied(TapSecError):
    pass


class PersistentStoreError(TapSecError):
    """Base failure of the M1 persistent trusted-kernel store."""


class StoreIntegrityError(PersistentStoreError):
    """Database, schema, or cross-table integrity failed."""


class MigrationError(PersistentStoreError):
    """The database schema version does not match the pinned code."""


class RecoveryRequired(PersistentStoreError):
    """A fail-closed recovery gate remains open."""


class IdempotencyConflict(PersistentStoreError):
    """An idempotency key was reused for different input."""


class OperationAborted(PersistentStoreError):
    """A recovered or aborted operation cannot be silently reused."""


class IPCError(TapSecError):
    """Base failure of authenticated local IPC."""


class IPCAuthenticationError(IPCError):
    """The request or response MAC, role, or identity was invalid."""


class IPCReplayError(IPCError):
    """A non-idempotent replay or stale sequence was rejected."""


class IPCUnavailable(IPCError):
    """A required local service was unavailable."""


class KeyCustodyError(IPCError):
    """Key material did not satisfy local custody requirements."""


class ServiceRecoveryRequired(IPCError):
    """A service has unresolved witnessed or unwitnessed intents."""
