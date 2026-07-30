# Security and validation scope

```yaml
scope:
  owned_systems_only: true
  synthetic_fixtures: true
  real_credentials: false
  live_payloads: false
  third_party_targeting: false
  external_propagation: false
  autonomous_retaliation: false
  purpose: defense_detection_containment_recovery
```

The repository implements contracts, negative fixtures, local state transitions,
mock capability controls, hash-chain witness records, and release-evidence binding.
It does not include offensive tooling, credential harvesting, persistence mechanisms,
or actions against third-party systems.
