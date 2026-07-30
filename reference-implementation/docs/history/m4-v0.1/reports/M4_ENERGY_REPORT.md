# M4 energy

No RAPL or hwmon energy counter was exposed. Host NVIDIA telemetry exposed
instantaneous power samples only; those samples were not attributable to Katy
and were not integrated into a justified energy result.

Result: `ENERGY_UNAVAILABLE`; Joules are null. No CPU time, utilization or TDP
proxy was reported as Joules. FX39 passed the honesty boundary; FX38 and M4-G13
remain BLOCKED.
