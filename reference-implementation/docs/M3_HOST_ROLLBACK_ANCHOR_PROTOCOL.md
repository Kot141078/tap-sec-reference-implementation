# M3 Host Rollback Anchor Protocol

## Objective

A local append-only witness database can be replaced by an older valid copy by an actor able to manipulate its storage. M3 adds a separately owned host-anchor service that retains the latest accepted witness root in another signature chain.

## Anchor record

Each record binds:

```text
anchor sequence
prior anchor hash
witness service identity
witness sequence
witness record hash
witness signature reference
wall/monotonic time
anchor record signature
```

## Startup comparison

The witness service verifies its own chain, obtains the latest anchor record, and compares sequence/root relationships.

```text
witness latest < anchor latest
or
same sequence with different root
or
invalid anchor signature/chain
→ rollback_detected
→ service health FAILED
→ witness append blocked
→ trusted mutations blocked
```

A signature failure is translated into a degraded fail-closed service state. It must not merely crash the process and leave the supervisor to interpret absence ambiguously.

## Outage behavior

```text
anchor unavailable
→ witness cannot return ANCHORED for critical append
→ state/authority/memory local commit forbidden
→ WITNESS_HOLD
```

Read-only verification and inspection operations may remain available when policy allows; reduction or isolation may proceed through predeclared emergency paths.

## Limit

The anchor is on the same host. Root can bypass DAC, replace both databases, steal both private keys or alter the kernel. M3 therefore names this a **host-local rollback anchor**, not an out-of-band A3/A4 witness.
