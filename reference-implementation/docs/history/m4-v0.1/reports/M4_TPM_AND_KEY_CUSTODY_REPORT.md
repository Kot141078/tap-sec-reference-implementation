# M4 TPM and key custody

Exact positive claim class: `VTPM_EMULATED`. QEMU+swtpm exposed TPM 2.0; seal
round-trip and vTPM sign/verify succeeded, and an altered PCR policy was
denied. The guest probe preserves the emulated classification.

The physical host exposed no TPM character/sysfs device and no physical
non-exportable signing proof. A software secret released after unseal is not
non-exportable hardware signing. Wrong-machine testing was BLOCKED because
only one vTPM context existed. M4-G07 is therefore
`BLOCKED_NO_PHYSICAL_HARDWARE_ROOT`.
