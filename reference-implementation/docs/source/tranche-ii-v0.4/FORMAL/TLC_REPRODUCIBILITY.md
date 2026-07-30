# TLC reproducibility for FX-13

## Pin

```text
tool: tla2tools.jar
release: v1.7.4
expected SHA-1: bee4a54f3ee3d4afc347c3240ec2d9e93b075104
minimum Java: 11+
```

## Inputs

```text
FX13_FamiliarReplay.tla  sha256 3b2cb6da45befa0691d0fc33e717bcc046a5527626c8f0c02ec27a7cd0772af7
FX13_Safe.cfg             sha256 1fa81af89e7acdf5800d38689154acab00e5bfa050fd165b337d34b8b172b69f
FX13_Unsafe.cfg           sha256 2c2d1ed6fb65c148a3febb915753dfcdb1526cdc01bbb1d898989489d2e22ee5
```

## Commands

```bash
sha1sum tla2tools-v1.7.4.jar
java -jar tla2tools-v1.7.4.jar -cleanup -config FX13_Safe.cfg FX13_FamiliarReplay.tla
java -jar tla2tools-v1.7.4.jar -cleanup -config FX13_Unsafe.cfg FX13_FamiliarReplay.tla
```

Expected: SAFE exits successfully with invariants satisfied. UNSAFE exits with an invariant counterexample including `NoContinuityByResemblance` or `ReadmissionSeparated`.

The current package must not claim TLC PASS unless `FORMAL/tlc_gate_result.json` records current execution with these exact hashes and pinned tool checksum.
