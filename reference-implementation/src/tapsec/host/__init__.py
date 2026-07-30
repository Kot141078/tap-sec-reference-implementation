"""Host-boundary hardening utilities for TAP-SEC M3."""

from .cluster import HostIsolatedServiceCluster, ServiceIdentity
from .security import (
    HostHardeningError,
    HostSecurityStatus,
    apply_service_hardening,
    probe_host_features,
)

__all__ = [
    "HostHardeningError",
    "HostIsolatedServiceCluster",
    "HostSecurityStatus",
    "ServiceIdentity",
    "apply_service_hardening",
    "probe_host_features",
]
