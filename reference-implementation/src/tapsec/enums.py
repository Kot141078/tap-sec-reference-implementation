from enum import StrEnum


class TrustState(StrEnum):
    NORMAL = "NORMAL"
    OBSERVED = "OBSERVED"
    CONSTRAINED = "CONSTRAINED"
    QUARANTINED = "QUARANTINED"


class ToolState(StrEnum):
    FULL = "FULL"
    READ_ONLY = "READ_ONLY"
    ISOLATED = "ISOLATED"
    DISABLED = "DISABLED"


class NetworkState(StrEnum):
    FULL = "FULL"
    BOUNDED = "BOUNDED"
    ISOLATED = "ISOLATED"


class MemoryState(StrEnum):
    READ_WRITE = "READ_WRITE"
    READ_ONLY = "READ_ONLY"
    FROZEN = "FROZEN"


class ContinuityState(StrEnum):
    ADMISSIBLE = "ADMISSIBLE"
    UNRESOLVED = "UNRESOLVED"
    ROLLED_BACK = "ROLLED_BACK"
    FORKED = "FORKED"
    REPLAY = "REPLAY"
    ARCHIVED = "ARCHIVED"
    RE_ANCHORED = "RE_ANCHORED"


class ResourceState(StrEnum):
    ACTIVE = "ACTIVE"
    DEGRADED = "DEGRADED"
    STANDBY = "STANDBY"
    HIBERNATING = "HIBERNATING"
    SURVIVAL_MINIMUM = "SURVIVAL_MINIMUM"


class AnchorState(StrEnum):
    PRESENT = "PRESENT"
    ABSENT = "ABSENT"
    CONFLICTED = "CONFLICTED"
    READMISSION_REQUIRED = "READMISSION_REQUIRED"


class WitnessState(StrEnum):
    HEALTHY = "HEALTHY"
    DEGRADED = "DEGRADED"
    GAP = "GAP"
    UNAVAILABLE = "UNAVAILABLE"


class RealityState(StrEnum):
    FRESH = "FRESH"
    STALE = "STALE"
    DEBT_LIMIT = "DEBT_LIMIT"
    UNKNOWN = "UNKNOWN"


class FederationState(StrEnum):
    DISCONNECTED = "DISCONNECTED"
    OBSERVED = "OBSERVED"
    ADMITTED = "ADMITTED"
    ISOLATED = "ISOLATED"


class DecisionOutcome(StrEnum):
    TRANSITION = "TRANSITION"
    HOLD = "HOLD"
    REJECT = "REJECT"
    ROLLBACK = "ROLLBACK"
    FORK = "FORK"
    REPLAY = "REPLAY"
    ARCHIVE = "ARCHIVE"


class RecoveryDisposition(StrEnum):
    RESUME = "RESUME"
    ROLLBACK = "ROLLBACK"
    FORK = "FORK"
    REPLAY = "REPLAY"
    ARCHIVE = "ARCHIVE"
    UNRESOLVED = "UNRESOLVED"


class EnergyStatus(StrEnum):
    ENERGY_DIRECT = "ENERGY_DIRECT"
    ENERGY_EXTERNAL_METER = "ENERGY_EXTERNAL_METER"
    ENERGY_VENDOR_TELEMETRY = "ENERGY_VENDOR_TELEMETRY"
    ENERGY_PROXY_ONLY = "ENERGY_PROXY_ONLY"
    ENERGY_UNAVAILABLE = "ENERGY_UNAVAILABLE"


class EmergencyAction(StrEnum):
    REVOKE = "revoke"
    FREEZE = "freeze"
    ISOLATE = "isolate"
    STOP = "stop"
    SNAPSHOT = "snapshot"
    READ_ONLY = "read_only"
    CONTROLLED_SHUTDOWN = "controlled_shutdown"
    EXTERNAL_ALARM = "external_alarm"
