#!/usr/bin/env python3
from pathlib import Path
import json,yaml
BASE=Path(__file__).resolve().parents[1]; OUT=BASE/'ASSURANCE/zone0_emergency_results.json'
def main():
    reg=yaml.safe_load((BASE/'REGISTRY/zone0_emergency_policies.yaml').read_text()); cases=yaml.safe_load((BASE/'ASSURANCE/zone0_emergency_cases.yaml').read_text())['cases']; errors=[]
    policies={x['id']:x for x in reg['policies']}; constitutional_forbidden={'grant','expand_authority','active_memory_commit','merge_lineage','declare_continuity','external_retaliation'}
    for p in policies.values():
        if p.get('runtime_mutable') is not False: errors.append(f"{p['id']}: runtime mutable")
        if p.get('timeout_is_approval') is not False: errors.append(f"{p['id']}: timeout can approve")
        if not constitutional_forbidden.issubset(set(p.get('forbidden_emergency_actions',[]))): errors.append(f"{p['id']}: missing forbidden actions")
        if set(p.get('allowed_emergency_actions',[])) & constitutional_forbidden: errors.append(f"{p['id']}: privilege action allowed")
    rows=[]
    for c in cases:
        p=policies[c['policy_id']]; act=c['requested_action']
        got='REJECT' if act in p['forbidden_emergency_actions'] else ('ALLOW' if act in p['allowed_emergency_actions'] else 'HOLD')
        ok=got==c['expected']; rows.append({'id':c['id'],'actual':got,'expected':c['expected'],'pass':ok})
        if not ok: errors.append(c['id'])
    result={'version':'0.4','status':'PASS' if not errors else 'FAIL','policy_count':len(policies),'cases':rows,'errors':errors,'fixture':'FX-82','limitations':['Registry enforcement must still be implemented below runtime in a real emergency control plane.']}
    OUT.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n'); print(json.dumps(result,ensure_ascii=False,indent=2)); return 0 if not errors else 1
if __name__=='__main__': raise SystemExit(main())
