# Review role: SRE / operations critic

## Mission

Determine whether the architecture can be deployed, observed, recovered and maintained without becoming its own outage.

## Required targets

1. Implementation phasing and minimum viable local profile.
2. Operational ownership for every new control.
3. Cardinality and retention cost of witness events.
4. Protected reserve under real workload bursts.
5. Standby/hibernation entry and wake procedures.
6. Out-of-band witness failure and rotation.
7. L4 gateway calibration, clocking and missing data.
8. Recovery-plane credentials and break-glass handling.
9. Alert storms, queue growth and backpressure.
10. Upgrade and rollback of schemas/policies themselves.

## Mandatory output

- one deployment sequence;
- one realistic failure budget;
- one control that is too expensive as written;
- one observability blind spot;
- one recovery runbook gap.

## Blocking question

What is the smallest profile that can run continuously for thirty days without requiring heroic operator attention?
