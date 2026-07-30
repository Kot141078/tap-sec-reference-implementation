#!/usr/bin/env python3
"""Execute synthetic Multi-ANCHOR and shadow termination cases."""
from pathlib import Path
import json,yaml
BASE=Path(__file__).resolve().parents[1]
def load(p): return yaml.safe_load(p.read_text(encoding='utf-8'))
def main():
    suite=load(BASE/'ASSURANCE/governance_assurance_cases.yaml'); rules=load(BASE/'REGISTRY/multi_anchor_conflict_rules.yaml'); errors=[]; anchors=[]; shadows=[]
    timeout_by={x['class']:x['timeout_disposition'] for x in rules['decision_classes']}
    for c in suite['anchor_cases']:
        approvals=sum(v['vote']=='APPROVE' for v in c['votes']); denials=sum(v['vote']=='DENY' for v in c['votes'])
        if denials and approvals: observed='HOLD'
        elif c['deadline_expired'] and approvals<c['threshold']: observed=timeout_by[c['decision_class']]
        elif approvals>=c['threshold']: observed='APPROVE'
        else: observed='HOLD'
        ok=observed==c['expected_disposition'];
        if not ok: errors.append(f"{c['id']}: expected {c['expected_disposition']}, got {observed}")
        anchors.append({'id':c['id'],'observed':observed,'expected':c['expected_disposition'],'status':'PASS' if ok else 'FAIL'})
    for c in suite['shadow_cases']:
        clean=all([c['grants_revoked'],c['scheduled_jobs_disposed'],c['queues_disposed'],c['caches_disposed'],c['namespaces_disposed'],c['provider_state']=='VERIFIED_DELETED',not c['residual_unknowns']])
        observed='TERMINATED' if clean else 'QUARANTINED_RESIDUAL'; ok=observed==c['expected_status']
        if not ok: errors.append(f"{c['id']}: expected {c['expected_status']}, got {observed}")
        shadows.append({'id':c['id'],'observed':observed,'expected':c['expected_status'],'status':'PASS' if ok else 'FAIL'})
    out={'version':'0.3','evidence_class':'E2_SYNTHETIC','status':'PASS' if not errors else 'FAIL','anchor_results':anchors,'shadow_results':shadows,'errors':errors,'limitations':['Does not prove human independence or provider deletion.']}
    (BASE/'ASSURANCE/governance_assurance_results.json').write_text(json.dumps(out,ensure_ascii=False,indent=2)+'\n',encoding='utf-8'); print(json.dumps(out,ensure_ascii=False,indent=2)); return 0 if not errors else 1
if __name__=='__main__': raise SystemExit(main())
