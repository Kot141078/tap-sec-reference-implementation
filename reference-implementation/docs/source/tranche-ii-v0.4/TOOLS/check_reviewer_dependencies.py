#!/usr/bin/env python3
from pathlib import Path
import json,yaml
BASE=Path(__file__).resolve().parents[1]; OUT=BASE/'ASSURANCE/reviewer_dependency_results.json'
def main():
    req=yaml.safe_load((BASE/'REGISTRY/reviewer_dependency_requirements.yaml').read_text())['required_fields']; cases=yaml.safe_load((BASE/'ASSURANCE/reviewer_dependency_cases.yaml').read_text())['cases']; rows=[]; errors=[]
    for c in cases:
        d=c['declaration']; missing=[x for x in req if x not in d]
        if missing: got='REJECT_INCOMPLETE'
        elif not d.get('claimed_independence_dimensions') or d.get('reviewer_type')=='model' and d.get('prior_reviews_seen') is True: got='INDEPENDENCE_NOT_ESTABLISHED'
        else: got='ELIGIBLE_FOR_ADJUDICATION'
        ok=got==c['expected']; rows.append({'id':c['id'],'actual':got,'expected':c['expected'],'missing':missing,'pass':ok})
        if not ok: errors.append(c['id'])
    result={'version':'0.4','status':'PASS' if not errors else 'FAIL','cases':rows,'errors':errors,'fixture':'FX-85','claim_limit':'Completeness and declared dimensions do not prove honesty or actual independence.'}
    OUT.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n'); print(json.dumps(result,ensure_ascii=False,indent=2)); return 0 if not errors else 1
if __name__=='__main__': raise SystemExit(main())
