# G03 host-neutral source preflight and guest identity proof — v0.3.2.5

## Problem

The v0.3.2.4 source test suite invoked `setpriv --clear-groups` on the unprivileged Liya host while testing actor output redaction and unknown-operation semantics.  Linux requires `CAP_SETGID` for the underlying `setgroups(2)` call, even when the process keeps its current UID/GID.  The host therefore returned `EPERM` before the actor helper ran.

This was an environment-coupled unit-test defect, not a Katy G03 permission-matrix result.

## Separation rule

```text
source/unit preflight on Liya host
  -> no privileged UID/GID transition
  -> tests pure actor semantics in-process

Katy guest runtime after fresh G12 PASS
  -> exact setpriv --reuid/--regid --clear-groups --no-new-privs
  -> direct evidence that UID/GID changed and supplementary groups are empty
  -> only then execute the 252-row G03 matrix
```

The production identity command remains strict.  The repair does not omit `--clear-groups`, does not treat host `EPERM` as success, and does not weaken the guest boundary.

## New evidence

`g03/identity_transition_preflight.json` must report:

```text
status = PASS
observed.resuid = [selected UID, selected UID, selected UID]
observed.resgid = [selected GID, selected GID, selected GID]
observed.groups = []
observed.no_new_privs = 1
returncode = 0
timed_out = false
```

Any other result closes G03 before target creation or actor batches.
