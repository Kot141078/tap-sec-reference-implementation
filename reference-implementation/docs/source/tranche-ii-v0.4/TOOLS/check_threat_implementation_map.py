#!/usr/bin/env python3
from __future__ import annotations
from pathlib import Path
import json,yaml
BASE=Path(__file__).resolve().parents[1]; OUT=BASE/'ASSURANCE/threat_implementation_map_results.json'
def y(p): return yaml.safe_load((BASE/p).read_text(encoding='utf-8'))
def main():
    threats=y('REGISTRY/threats.yaml')['threats']; m=y('REGISTRY/threat_implementation_map.yaml')['rows']
    controls={x['id'] for x in y('REGISTRY/controls.yaml')['controls']}; kernels={x['id'] for x in y('REGISTRY/trusted_components.yaml')['components']}
    hard={x['id'] for x in y('REGISTRY/hard_invariants.yaml')['invariants']}; fixtures={x['id'] for x in y('REGISTRY/fixture_candidates.yaml')['fixtures']}
    profiles={x['id'] for x in y('REGISTRY/implementation_phasing.yaml')['profiles']}; gates={x['id'] for x in y('REGISTRY/normative_readiness_gates.yaml')['gates']}
    errors=[]; rows={x['threat_id']:x for x in m}; tids={x['id'] for x in threats}
    if set(rows)!=tids: errors.append(f"map coverage mismatch missing={sorted(tids-set(rows))} extra={sorted(set(rows)-tids)}")
    required=['minimum_profile','required_control_ids','trusted_kernel_dependencies','hard_invariant_ids','fixture_ids','evidence_floor','release_gate','deployment_blocking']
    for t in threats:
        r=rows.get(t['id']);
        if not r: continue
        for k in required:
            if k not in r or r[k] in [None,[], '']: errors.append(f"{t['id']}: missing {k}")
        if r.get('minimum_profile') not in profiles: errors.append(f"{t['id']}: unknown profile")
        for x in r.get('triggered_profiles',[]):
            if x not in profiles: errors.append(f"{t['id']}: unknown triggered profile {x}")
        for x in r.get('required_control_ids',[]):
            if x not in controls: errors.append(f"{t['id']}: unknown control {x}")
        for x in r.get('trusted_kernel_dependencies',[]):
            if x not in kernels: errors.append(f"{t['id']}: unknown kernel {x}")
        for x in r.get('hard_invariant_ids',[]):
            if x not in hard: errors.append(f"{t['id']}: unknown invariant {x}")
        for x in r.get('fixture_ids',[]):
            if x not in fixtures: errors.append(f"{t['id']}: unknown fixture {x}")
        if r.get('release_gate') not in gates: errors.append(f"{t['id']}: unknown release gate")
        if t.get('priority')=='P0' and r.get('deployment_blocking') is not True: errors.append(f"{t['id']}: P0 not deployment blocking")
        if t.get('priority')=='P0' and r.get('evidence_floor') not in {'E3','E4','E5','E6','E7','E8'}: errors.append(f"{t['id']}: weak evidence floor")
    result={'version':'0.4','status':'PASS' if not errors else 'FAIL','threat_count':len(threats),'mapped_count':len(rows),'P0_count':sum(x['priority']=='P0' for x in threats),'P1_count':sum(x['priority']=='P1' for x in threats),'errors':errors,'evidence_class':'E2_TRACEABILITY_CHECK','limitations':['Complete traceability does not establish control effectiveness or field assurance.']}
    OUT.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n',encoding='utf-8'); print(json.dumps(result,ensure_ascii=False,indent=2)); return 0 if not errors else 1
if __name__=='__main__': raise SystemExit(main())
