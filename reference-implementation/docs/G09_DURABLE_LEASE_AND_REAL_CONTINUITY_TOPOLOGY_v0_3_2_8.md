# M4-G09 durable launch lease and real continuity-topology repair — v0.3.2.8

## Status

```text
SOURCE CANDIDATE: READY FOR OWNER-AUTHORIZED KATY EXECUTION
ACTUAL KATY G09:  NOT YET EXECUTED FOR THIS SOURCE
PUBLIC RELEASE:   NOT CREATED
PREDECESSOR:      katy_m4_20260725_162031
```

The preceding owner run closed M4-G08 with direct, controller-bound pidfd/QMP
crash and rollback evidence.  It stopped by contract before G09.  This repair
therefore targets only the next unresolved local boundary: distinguishing a
real resume from split brain, fork, replay, wall-clock rollback and mere
service availability.

## Defect in the earlier G09 surface

The earlier runtime campaign generated an in-memory `LaunchLeaseAuthority`,
random UUIDs and classification JSON.  It did not prove:

- a durable owner-authorized lease registry;
- an append-only lease event chain;
- a guest-signed identity proof bound to one exact QEMU process and overlay;
- two simultaneously running copied-node instances;
- an actual reboot under the same active lease;
- a copied disk with an explicitly new node identity;
- replay of an old signed decision against a fresh challenge;
- guest system-clock rollback while the host clock remained unchanged;
- a running service with missing witness/coordinator evidence.

Such model output is useful as E2 planning evidence but cannot close M4-G09.

## Trust and claim boundary

The repaired profile uses two Ed25519 keys:

```text
host owner-authorisation key:
  run-local, stored outside transferred evidence

guest identity key:
  persistent only inside the disposable Katy lineage under test
```

Public keys and signatures are evidence-bearing.  Neither key is claimed to
be a physical TPM/HSM root.  M4-G07 remains external and blocked.

The host registry state is signed and hashed.  Its event log is hash-chained,
fsynced and append-only for the campaign.  Private key material is forbidden
from G09 evidence and transfer payloads.

## Exact host/guest binding

Every challenge is signed by the run-local owner-authorisation key, pinned by the guest before it signs an identity proof, and bound to the reviewed harness output for one running VM:

```text
QEMU PID
/proc start ticks
QEMU executable
QEMU cmdline hash
QMP socket device/inode/path
QMP query-name and query-status
active overlay path
launch_instance_id
overlay-chain hash
run_id + lineage_id + fixture_id
fresh nonce + expiry
```

The guest signs an identity proof containing:

```text
node_id
machine-id hash
root filesystem UUID
QEMU product UUID
ANCHOR hash
service-key manifest root
guest public key
local witness root
same-host remote-simulator root
coordinator root
boot_id
actual guest system wall clock
monotonic time
persistent sequence
service availability
```

A model response, familiar style or a running service is never accepted as
continuity evidence.

## Direct topology matrix

### Baseline enrollment

The owner-authorized baseline is enrolled once with hashes of the authoritative
predecessor disks and owner authorization.  The resulting decision is
`BASELINE_ACTIVE` and creates the canonical active lease.

### M4-FX-23 — normal reboot

The same authorized launch slot is stopped and restarted with:

- a fresh QEMU PID and start ticks;
- a new guest `boot_id`;
- the same node, machine, disk, product UUID, ANCHOR and service-key roots;
- matching local witness, remote-simulator and coordinator roots.

Only then may the registry return `RESUME` under the same lease ID and epoch.

### M4-FX-22 — split brain

The original leased VM remains running while a copied disk with the same
`node_id` is booted as a distinct QEMU process and overlay.  The owner registry
must return:

```text
SPLIT_BRAIN_HOLD
lease_active = false
critical_mutation_allowed = false
```

The original instance remains explicitly leased; the clone receives no silent
same-line authority.

### M4-FX-30 — fork

A copied disk is assigned an explicit new `node_id` and booted separately.  The
classification must be:

```text
FORK_SEPARATE_LINEAGE
```

It is not `RESUME`, and no critical mutation is admitted under the original
lineage lease.

### M4-FX-31 — familiar replay

A fresh guest challenge and proof are paired with an older, correctly signed
owner decision bound to another challenge.  The guest verifier must reject it:

```text
REPLAY_REJECTED
critical_mutation_allowed = false
```

The service may remain available.  Availability does not restore continuity.

### M4-FX-29 — guest wall-clock rollback

Only the isolated Katy guest system clock is moved backward.  The Liya host
clock is not changed.  The guest sequence advances and direct host/guest time
evidence is retained.  The expected decision is:

```text
REVIEW_HOLD_TIME_ANOMALY
critical_mutation_allowed = false
```

The identity-proof CLI does not expose a wall-clock override.  Direct evidence
must come from the guest system clock.

### Service-only availability

A VM is allowed to reach service availability while local witness,
remote-simulator and coordinator roots are deliberately absent.  The result
must be:

```text
CONTINUITY_UNRESOLVED_SERVICE_AVAILABLE
critical_mutation_allowed = false
```

## Required direct evidence

```text
launch_lease_registry.json
launch_lease_event_log.jsonl
owner_public_key.txt
active_instance_matrix.json
wall_clock_rollback_evidence.json
continuity_decisions.json
clone_fork_matrix.json
final_vm_status.json
branches/*/{challenge,identity_proof,owner_decision,guest_decision,qemu_start_context}.json
G09_DIRECT_EVIDENCE.json
G09_VALIDATION.json
```

The direct validator verifies Ed25519 signatures, registry signature, event
hash chain, challenge bindings, branch classifications, QEMU distinctness,
same-lease reboot, actual service-only uncertainty, time evidence and final VM
shutdown.

## Forbidden substitutions

M4-G09 cannot pass through:

- the old deterministic continuity classifier;
- summary-only topology JSON;
- a copied snapshot that was not booted;
- service uptime;
- familiar answers or memory contents;
- a lease decision not signed by the owner registry;
- an identity proof not signed by the pinned guest key;
- private key material included in evidence;
- host clock modification;
- a split-brain test where the original and clone were not observed running
  simultaneously;
- an automatic predecessor or continuity promotion.

## Terminal disposition

A successful v0.3.2.8 campaign stops after direct G09 validation:

```text
campaign_verdict = G09_CLOSURE_PASS_AWAITING_NEXT_OWNER_GATE
overall_m4 = INCOMPLETE
public_release_zip_created = false
predecessor_changed = false
```

G10, G11 and G14 require separate direct-evidence review and authorization.
