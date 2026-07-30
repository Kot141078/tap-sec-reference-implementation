# M4 host and failure domains

KVM/VMX was unavailable. The selected fallback is a full, dedicated
QEMU 8.2.2 TCG VM with 2 vCPU, 4096 MiB RAM, dedicated qcow2 OS and witness
simulation disks, swtpm-backed vTPM, serial recovery and a restricted
loopback-only user network without guest default route or DNS.

The Katy guest has its own kernel/userspace and systemd PID 1. It does not
share a host directory containing private c data. QEMU's internal sandbox was
disabled because the rootless extracted toolchain could not use its packaged
seccomp path; the process still ran unprivileged. This is a limitation, not a
hardware/isolation PASS.

The protocol witness simulation is on the same physical host and therefore
cannot prove independent power, kernel, storage or administrator failure
domains. M4-G05/G06 remain BLOCKED.
