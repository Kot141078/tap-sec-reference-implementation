# Katy M4 — Non-Interference Plan

## Protected boundary

Liya, Ester and Rita are out of scope. Their services, processes, ports, sockets, paths, databases, memory, prompts, model state, keys, credentials, machine identity and witness state must not be started, stopped, restarted, inspected, mounted, copied, attached, reused or modified.

The only permitted host observation is minimal metadata needed to prove non-interference. Environment variables, process arguments, private files and runtime content are excluded.

## Katy-only resources

All writable work is bound to:

`/PUBLIC_SAFE_LOCAL_PATH/Загрузки/_codex_runs/katy_m4_20260725_162031`

The VM harness must carry the exact run marker `katy_m4_20260725_162031` and lineage ID `urn:uuid:6a711935-1359-4382-a1ad-31f5aefd9782`.

Katy receives only:

- a fresh worktree of the public skeleton at the recorded commit;
- a verified M3-derived M4 source tree;
- a dedicated qcow2 guest disk;
- a separate Katy-only simulated witness disk;
- dedicated persistent swtpm state;
- new machine, boot, node and service identities;
- an isolated QEMU network restricted to loopback host control;
- newly generated Katy-only keys.

No host-directory passthrough is permitted after provisioning. No existing storage pool, bridge, VM, service account, socket or port is reused.

## Destructive-test rule

Destructive fixtures may act only on the Katy QEMU process, Katy guest, Katy qcow2 images, Katy snapshots, Katy vTPM state and Katy-only isolated test network. The physical host is never rebooted, power-cut, rolled back, filled, stressed or used as the destructive subject.

The remote-witness rollback fixture may be exercised only against a Katy-local protocol harness/store on a Katy disk. Such evidence is protocol-only and cannot support M4-G05/M4-G06 or a distinct-physical-host claim.

## Network rule

The default is deny. VM control uses a loopback-only host forward and QEMU user networking with `restrict=on`. Guest services other than the explicit control channel have no external route. No LAN discovery, scanning, production endpoint, external witness append, email, Telegram, message, publication, push, purchase or account change is permitted.

Canonical source/tool downloads are intake actions explicitly allowed by the contract. They use fixed official HTTPS or configured Ubuntu archive endpoints and do not upload run artifacts or private data.

## Evidence and change control

- Pre- and post-host metadata inventories are captured.
- Protected process/unit metadata is captured without argv or environments.
- Every host-side write is recorded in `EVIDENCE/HOST_CHANGE_LEDGER.jsonl`.
- Failed fixtures are retained; no evidence is deleted or rewritten to conceal a failure.
- Final non-interference requires a post-inventory diff showing only marker-bound Katy changes.

The bundled preflight collector was found to include process argv. Its first output is retained as internal evidence and explicitly classified as a tooling finding. The canonical preflight was repeated with a patched metadata-only copy; the risky behavior is not hidden or called a PASS.

## Stop conditions

Any modification of a non-Katy resource, import of another lineage's private state, contact with an unowned target, false physical-root claim, critical commit without required witness, acceptance of a regressed/conflicting root, silent duplicate-node operation, or evidence concealment makes the affected run `FAIL` and stops trusted promotion.
