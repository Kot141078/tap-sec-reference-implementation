# M3 Operational Runbook

## Preconditions

- owned Linux laboratory;
- root launcher permission;
- Python 3.11+ and locked dependencies;
- `setpriv` available;
- libseccomp available when the profile requires seccomp;
- no production credentials or third-party targets.

## Standard validation

```bash
PYTHONPATH=src python tools/run_m3.py --phase a1
PYTHONPATH=src python tools/run_m3.py --phase a2
PYTHONPATH=src python tools/run_m3.py --phase a3
PYTHONPATH=src python tools/run_m3.py --phase b1
PYTHONPATH=src python tools/run_m3.py --phase b2
PYTHONPATH=src python tools/run_m3.py --phase finalize
```

Review:

```text
evidence/m3_fixture_results.json
evidence/host_feature_probe.json
evidence/systemd_profile_check.json
evidence/m3_formal_explorer.json
evidence/tlc_gate_result.json
evidence/energy_probe.json
evidence/RELEASE_EVIDENCE.json
QA_REPORT.json
```

## Failure interpretation

### Peer credential mismatch

- reject request;
- retain authentication evidence;
- do not fall back to signature-only acceptance.

### Anchor unavailable

- block critical witness append;
- block local trusted mutation;
- preserve PREPARED/HOLD state;
- do not treat timeout as approval.

### Witness rollback detected

- start witness service only in degraded inspection mode;
- block append;
- deny state/authority/memory critical commit;
- require owner/recovery investigation;
- do not overwrite the anchor to match the rolled-back witness.

### Anchor chain invalid

- report FAILED health;
- block witness progression;
- preserve database copies and public keys for examination;
- do not regenerate keys or reset history automatically.

### Service killed during request

- use exact authenticated retry only;
- verify cached response binding;
- if outcome cannot be determined, enter explicit recovery hold.

## Systemd deployment profiles

The supplied units are reference artefacts. `systemd-analyze verify` checks syntax/static directives. Runtime enforcement requires installation under systemd as PID 1, creation of service users/groups and deployment-specific paths. Static PASS is not runtime PASS.

## Clean shutdown

Stop callers before dependencies:

```text
memory / authority / state
→ witness
→ anchor
```

Do not delete service roots, keys, databases or sequence files as part of ordinary shutdown.
