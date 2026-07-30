# Security and claim boundary

This repository is a public-safe research reference implementation. It is not production-ready and is not a safety certification.

Do not submit real credentials, private keys, private infrastructure topology, active incident data, or third-party exploit targets in public issues.

The release does not claim closure of physical remote-witness independence, physically separate append-only custody, physical non-exportable TPM/HSM custody, or direct Katy-attributable Joule measurement.

## Public path-disclosure policy

Concrete host-specific paths, owner profile paths, private run roots, credentials, and private topology are forbidden in publication-owned content. Literal denylist vocabulary used by scanners or documentation is not itself a disclosure. Explicit synthetic examples rooted at `/PUBLIC_SAFE_LOCAL_PATH/` are accepted only when they are part of the hash-pinned immutable reference artifact. The repository validator enforces these distinctions fail-closed.

