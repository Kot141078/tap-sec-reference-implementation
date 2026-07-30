"""TAP-SEC M4 external-anchor and hardware-custody reference models.

The M4 package deliberately separates protocol behaviour from deployment
mechanisms. Importing it never probes a host, opens a network connection, or
claims that a physical trust root exists.
"""

try:
    from .boot_identity import (
        BootIdentity,
        ContinuityBinding,
        ContinuityDecision,
        ContinuityOutcome,
        assess_continuity,
    )
    from .key_provider import (
        AttestationClaimClass,
        KeyCustodyMechanism,
        KeyDescriptor,
        KeyProvider,
        SoftwareEd25519KeyProvider,
    )
    from .remote_protocol import (
        PROTOCOL_VERSION,
        RemoteAppendRequest,
        RemoteAttestation,
        RemoteReceipt,
    )
except ModuleNotFoundError:
    # Minimal guest fixture execution may run before optional Python package
    # dependencies are installed. Submodules that are stdlib-only, including the
    # v0.3 fixture backend, must remain importable without importing the full
    # pydantic-backed M4 model surface.
    __all__: list[str] = []
else:
    __all__ = [
        "PROTOCOL_VERSION",
        "AttestationClaimClass",
        "BootIdentity",
        "ContinuityBinding",
        "ContinuityDecision",
        "ContinuityOutcome",
        "KeyCustodyMechanism",
        "KeyDescriptor",
        "KeyProvider",
        "RemoteAppendRequest",
        "RemoteAttestation",
        "RemoteReceipt",
        "SoftwareEd25519KeyProvider",
        "assess_continuity",
    ]
