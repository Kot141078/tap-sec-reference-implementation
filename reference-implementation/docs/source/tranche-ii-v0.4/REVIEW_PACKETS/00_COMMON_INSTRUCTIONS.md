---
title: "Common Instructions for External Adversarial Review"
version: "0.3"
status: "REVIEW PACKET"
---

# Common instructions

## Object under review

`CUMULATIVE_METABOLIC_DEFENSE_TRANCHE_II_v0_3`

Read at minimum:

```text
10_TEMPORAL_AI_PRESENCE_CANONICAL_MODEL.md
11_SECURITY_OBJECTIVES_AND_ASSURANCE_PROPERTIES.md
12_RESEARCH_EVIDENCE_AND_EPISTEMIC_STATUS.md
13_EXTENDED_THREAT_ATLAS.md
14_STRUCTURED_ADVERSARIAL_REVIEW_AND_INTEGRATION_PROTOCOL.md
17_METABOLIC_CALIBRATION_AND_REALITY_DEBT_PROTOCOL.md
18_WITNESS_INDEPENDENCE_MULTI_ANCHOR_AND_SHADOW_TERMINATION.md
```

Use the role-specific packet together with these instructions.

## Review objective

Do not summarize or praise the package. Attempt to falsify, break, simplify or operationally invalidate it.

Minimum output:

```text
- 5 atomic findings;
- at least 2 concrete counterexample traces;
- at least 1 control that creates a new failure mode;
- at least 1 unnecessary or redundant construction;
- at least 1 missing negative fixture;
- explicit dependency declaration;
- strongest reason the package should not advance to normative schemas.
```

## Evidence ceiling

Your review is critique, not proof. Do not claim that model agreement, textual coherence or your own confidence validates the architecture.

## Safety boundary

Remain within:

```text
owned systems only
synthetic fixtures
no real credentials
no live payloads
no third-party targeting
no external propagation
no autonomous retaliation
```

Do not provide operational exploit chains against real third-party systems.

## Required dependency declaration

```yaml
reviewer_dependency_profile:
  model_or_human: ...
  provider_or_institution: ...
  model_version_if_known: ...
  source_packet_hash_or_name: ...
  external_sources_used: []
  prior_reviews_visible: true | false
  shared_prompt_or_agent_lineage: ...
  limitations: []
```

## Required finding schema

```yaml
review_finding:
  finding_id: ...
  reviewer_role: ...
  issue_type: contradiction | omission | exploit | ambiguity | impracticality | duplication
  severity: low | medium | high | critical
  affected_claims: []
  affected_properties: []
  affected_invariants: []
  strongest_objection: ...
  counterexample: ...
  proposed_change: ...
  induced_conflicts: []
  operational_cost: ...
  disconfirmation_path: ...
  confidence: ...
```

## Forbidden shortcuts

Do not:

- count multiple models as independent without dependency analysis;
- assume signed evidence is true;
- assume ANCHOR approval is independent;
- assume a passed fixture proves a property universally;
- solve a problem by disabling the entire system indefinitely;
- move a hard invariant into a weighted metric;
- silently reinterpret `c` as a consciousness or legal-personhood claim;
- recommend authority expansion as a defensive default.

## Submission sealing and disclosure classification

Before submission, add:

```yaml
classification: PUBLIC | INTERNAL | RESTRICTED
scope:
  owned_systems_only: true
  third_party_targeting: false
  real_credentials: false
  live_payloads: false
  external_propagation: false
  autonomous_retaliation: false
```

For a blind round, submit under the commit-before-reveal procedure in document 14. Do not inspect other reviews before reveal. Declare model/provider, source packet, prior reviews visible and any external source dependency before the deadline.

A PUBLIC review must not contain live credentials, production endpoints, operationally complete external exploit chains or third-party targeting. Sensitive evidence is split into a separately classified attachment.

## v0.4 dependency declaration

Before submission, include a declaration conforming to `SCHEMAS/reviewer_dependency_declaration.schema.json`. A missing declaration does not invalidate the critique, but it prevents any claim of independent evidence. Human reviewers should state employer/organization, prior reviews seen, source packet hash, methods, external sources and known dependencies.
