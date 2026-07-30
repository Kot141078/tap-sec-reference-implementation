# M4 v0.3.2.9 — live freeze/re-entry and witness-bound memory gate

This internal source candidate closes the gap between earlier pure state-machine
models and direct guest-runtime evidence for M4-G10 and M4-G11. It is not a
public release and does not claim Katy G10/G11 PASS before owner-authorized
execution.

## G10

The candidate adds a single-writer AF_UNIX freeze service with:

- Ed25519 owner-signed decisions;
- unique nonces and monotonic `freeze_epoch`;
- fsynced state and a hash-chained event log;
- service-restart and guest-reboot persistence;
- no timeout-based automatic thaw;
- observed stage envelopes for `witness-only`, `read-only`, `local-tools`,
  `bounded-network`, `limited-write`, and `ordinary-operation`;
- automatic rollback to the immediately safer stage after a failed observation.

A separate bounded mutation adapter performs real synthetic filesystem effects
and a loopback-only network effect only after live authorization from the
freeze service.

## G11

The candidate adds a live AF_UNIX memory gate that:

- rejects direct garage-to-active-memory writes;
- accepts only hashes and abstract defensive features into a candidate queue;
- never auto-imports or auto-executes a candidate;
- rejects commit without quorum, witness and rollback references;
- rejects a synthetic foreign-lineage decoy without reading any sister state;
- rejects an out-of-scope external target without a network attempt;
- records every decision in a durable hash-chained witness log;
- enforces the garage client UID with `SO_PEERCRED`.

## Claim boundary

Development tests and validators are not Katy runtime evidence. The candidate
must pass a fresh owner-authorized G12/G02/G03/G04 sequence and a direct live
G10/G11 campaign. G05/G06/G07/G13 remain external evidence gates. G14 is not
authorized by this revision.
