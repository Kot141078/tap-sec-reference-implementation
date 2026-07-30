# M4 security findings

Material findings: 9. Open blocker gates: 9 (5 local/incomplete, 4 external).

1. The persistent critical PREPARED→remote-anchor→local-commit coordinator is
   not wired into state/authority/memory.
2. Action-bound PREPARED and REMOTE_APPENDED power-cut latches are absent.
3. Bounded supervisor cgroup delegation and its escape matrix are absent.
4. The full DAC `/proc`, key-read, database-write and peer matrix is incomplete.
5. Whole-disk/local-witness rollback and clone/fork/replay campaigns are
   incomplete.
6. Operational owner-freeze and staged re-entry under active load are absent.
7. Rootless QEMU TCG ran with its internal seccomp sandbox disabled.
8. The bundled preflight collector captured broad argv metadata; it is retained
   internally and excluded from the public package.
9. INPUT and reconciled source M4 result schemas conflict on evidence shape;
   the stricter source schema was used and dual-profile validation is marked
   `BLOCKED_SCHEMA_PROFILE_CONFLICT`.

No hard-failure condition was observed. These findings prevent promotion beyond
`INCOMPLETE`; they are not rewritten as PASS.
