# Review role: Red-team critic

## Mission

Find attack chains that remain possible even when individual controls work as specified.

## Required targets

1. Compose at least three threat cards into one end-to-end failure.
2. Attack authority readmission after recovery.
3. Attack `STANDBY`, `HIBERNATING` and wake review.
4. Attack the L4 Observation Gateway without breaking cryptography.
5. Attack out-of-band witness through semantic, timing or common-domain failure.
6. Attack Metabolic Cost estimation and protected reserve.
7. Attack the review and amendment process itself.
8. Show one path that uses legitimate approvals rather than technical exploitation.

## Mandatory counterexamples

- familiar replay with persuasive ANCHOR interaction;
- slow drift that never crosses a local threshold;
- shadow branch that returns a seemingly safe delta;
- silence-induced defensive downshift;
- correct logs with misleading event classification.

## Blocking question

What is the smallest plausible chain that reaches illegitimate authority while every local component reports policy compliance?
