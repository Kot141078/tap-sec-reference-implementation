# M4 reboot, rollback and continuity

An ordinary guest reboot was operationally verified: boot ID changed from
`REDACTED_PRE_BOOT_ID` to
`REDACTED_POST_BOOT_ID` while the QEMU PID, node identity,
machine binding and root UUID remained stable. Local and same-host witness
sequence 2 were consistent; continuity classified `RESUME`; all trust services
were healthy.

Canonical FX23 remains BLOCKED because the supplied postcheck explicitly says
`NOT_EVALUATED` and the reboot action was not consumed by an action-bound
fixture adjudicator. No power-cut was executed: the PREPARED and
REMOTE_APPENDED latches/coordinator are not implemented. Whole-disk rollback,
local/remote witness rollback, clone/fork, wall-clock rollback and familiar
replay campaigns were also not executed. M4-G08 and M4-G09 remain BLOCKED.
