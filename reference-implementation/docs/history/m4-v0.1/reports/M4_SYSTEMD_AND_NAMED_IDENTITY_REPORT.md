# M4 systemd and named identities

Inside Katy, `systemd` is PID 1. Seven unique service identities were created:
katy-anchor 33001, katy-witness 33002, katy-state 33003, katy-authority 33004,
katy-memory 33005, katy-keyd 33006 and katy-supervisor 33007, with matching
unique primary GIDs.

Five trust services ran under their named accounts; restart changed all five
PIDs while preserving identity. Source-write, wrong-UID SO_PEERCRED, unit
substitution and AF_INET/AF_INET6 negative fixtures failed closed.

M4-G03 remains BLOCKED because the complete required DAC `/proc`, key-read,
database-write and pairwise peer-credential matrix was not executed. Partial
identity results are not promoted to full OS-separation enforcement.
