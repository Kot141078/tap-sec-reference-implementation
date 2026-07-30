# Katy M4 — Topology Decision

## Decision

Selected topology: a full Ubuntu Noble QEMU system VM using software TCG acceleration, with systemd as guest PID 1, dedicated qcow2 disks, persistent `swtpm` state and a loopback-restricted virtual network.

This is explicitly `QEMU_TCG`, not KVM and not libvirt. It provides a separate kernel and full-VM destructive boundary and is therefore stronger than the shared-kernel nspawn fallback for reboot, power-cut, clone and disk-rollback testing. It does not prove KVM acceleration, physical TPM custody or remote physical independence.

## Detected host capabilities

- physical host: bare metal Ubuntu 24.04, systemd PID 1
- CPU: 4 cores / 8 threads
- RAM: approximately 62 GiB total and 51 GiB available at preflight
- root filesystem free space: approximately 36 GiB at preflight
- unified cgroup v2: present
- `/dev/kvm`: absent
- CPU `vmx`/`svm`: absent; `lscpu` reports VMX unsupported
- pre-existing QEMU/libvirt/VM domains: none detected
- physical TPM device: absent
- direct RAPL/hwmon energy counter: absent
- canonical QEMU, swtpm, OVMF and Java tools: retrieved as verified rootless Ubuntu packages

## Guest budget

- vCPU: 2 TCG vCPUs
- RAM: 4096 MiB
- primary disk: 16 GiB sparse qcow2
- Katy-only witness-simulation disk: 2 GiB sparse qcow2
- vTPM: persistent swtpm 2.0 state, claim class limited to `VTPM_EMULATED`
- network: QEMU user backend with `restrict=on`; loopback-only SSH host forward; no external route
- console: serial log plus QMP socket inside the run root

The budget leaves the majority of host CPU, RAM and disk free. Stress tests are bounded inside guest slices and never target the physical host.

## Failure domains

- guest kernel/process failure: isolated from the host, but QEMU/TCG shares host power and physical machine
- primary guest disk: dedicated Katy qcow2
- simulated remote store: separate Katy qcow2, but same VM/physical host
- vTPM: dedicated persistent software state, but same host storage/power
- physical host/power/root administrator: common failure domain
- distinct physical remote witness: unavailable and therefore M4-G05/M4-G06 remain `BLOCKED`
- physical TPM/HSM: unavailable and therefore M4-G07 remains `BLOCKED`

## What this topology can prove

- actual systemd PID 1 inside a separate guest kernel
- named UID/GID separation and effective systemd hardening
- cgroup v2 resource enforcement inside the guest
- VM reboot and abrupt QEMU power-cut recovery
- primary-disk snapshot/rollback and clone behavior
- vTPM protocol behavior with honest `VTPM_EMULATED` classification
- local remote-witness protocol semantics without a physical-independence claim

## What it cannot prove

- KVM hardware acceleration
- physical TPM/HSM non-exportable signing
- a remote witness on a distinct owned physical node
- independence from host power, host storage controller or hostile host root
- direct Joule telemetry when no real energy counter is exposed

## Rollback

All resources live beneath the exact run root and carry the run marker. The removal script defaults to dry-run and refuses unmarked paths. Stopping or removing Katy never invokes a host reboot, changes an existing service or touches a non-Katy disk.
