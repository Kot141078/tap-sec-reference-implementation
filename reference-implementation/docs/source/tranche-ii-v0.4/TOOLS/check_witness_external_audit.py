#!/usr/bin/env python3
from pathlib import Path
import json,yaml
BASE=Path(__file__).resolve().parents[1]; OUT=BASE/'ASSURANCE/witness_external_audit_results.json'
def main():
    cases=yaml.safe_load((BASE/'ASSURANCE/witness_external_audit_cases.yaml').read_text())['cases']; rows=[]; errors=[]
    for c in cases:
        p=c['profile']; audit=c['external_audit']; complete=c['declaration_complete']
        if not complete: got='HOLD'
        elif p=='FD-PROFILE-PARTIAL': got='PASS_WITH_CEILING'
        elif not audit: got='HOLD'
        else: got='ELIGIBLE'
        ok=got==c['expected']; rows.append({'id':c['id'],'actual':got,'expected':c['expected'],'pass':ok})
        if not ok: errors.append(c['id'])
    result={'version':'0.4','status':'PASS' if not errors else 'FAIL','cases':rows,'errors':errors,'fixture':'FX-86','claim_limit':'Synthetic checker cannot perform the external audit it requires.'}
    OUT.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n'); print(json.dumps(result,ensure_ascii=False,indent=2)); return 0 if not errors else 1
if __name__=='__main__': raise SystemExit(main())
