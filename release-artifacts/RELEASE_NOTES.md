# TAP-SEC M4 v0.3.2 release notes

This release closes the tested local Linux-host assurance boundary while retaining four external physical-evidence gates as `BLOCKED_EXTERNAL`.

```text
M4_PARTIAL_PASS_WITH_BLOCKED_GATES
M4_LOCAL_HOST_BOUNDARY_PASS=true
M4_FULL_PASS=false
```

Local gates passed: G00, G01, G02, G03, G04, G08, G09, G10, G11, G12, G14.

External blocked gates: G05, G06, G07, G13.

Fixture aggregate: 16 PASS, 24 PASS_FAIL_CLOSED, 2 BLOCKED_EXTERNAL, 0 FAIL.

Exact software ZIP SHA-256: `6760ee89bc92b9d8fea0de6a1642399ae3b126e7fa4508ac8f4921ab3de65942`.
