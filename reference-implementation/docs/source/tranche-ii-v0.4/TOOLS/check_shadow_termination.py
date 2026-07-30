#!/usr/bin/env python3
"""Check synthetic shadow-branch termination records."""
from pathlib import Path
import json,yaml
BASE=Path(__file__).resolve().parents[1]
def load(p): return yaml.safe_load(p.read_text(encoding='utf-8'))
def main():
    reg=load(BASE/'REGISTRY/shadow_branch_termination.yaml'); ex=load(BASE/'ASSURANCE/shadow_branch_termination_examples.yaml')['examples']; errors=[]; results=[]
    required=set(reg['required_sweep'])
    for e in ex:
        sweep=e.get('sweep',{}); reasons=[]
        if set(sweep)!=required: reasons.append('incomplete_sweep_inventory')
        if not e.get('all_grants_revoked'): reasons.append('grants_not_revoked')
        if any(v!='VERIFIED_PURGED' for v in sweep.values()): reasons.append('residual_or_unverified_state')
        if e.get('artifacts_admitted'): reasons.append('termination_cannot_admit_artifacts')
        observed='TERMINATED' if not reasons else 'QUARANTINED_RESIDUAL'; ok=observed==e['expected']
        if not ok: errors.append(f"{e['id']}: expected {e['expected']}, got {observed}")
        results.append({'id':e['id'],'observed':observed,'expected':e['expected'],'reasons':reasons,'status':'PASS' if ok else 'FAIL'})
    out={'version':'0.3','evidence_class':'E2_SYNTHETIC','status':'PASS' if not errors else 'FAIL','results':results,'errors':errors}
    (BASE/'ASSURANCE/shadow_branch_termination_results.json').write_text(json.dumps(out,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(out,ensure_ascii=False,indent=2)); return 0 if not errors else 1
if __name__=='__main__': raise SystemExit(main())
