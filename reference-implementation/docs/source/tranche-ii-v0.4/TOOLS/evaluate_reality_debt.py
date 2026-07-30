#!/usr/bin/env python3
"""Execute v0.3 synthetic Reality Debt cases."""
from pathlib import Path
import json,yaml
BASE=Path(__file__).resolve().parents[1]
def load(p): return yaml.safe_load(p.read_text(encoding='utf-8'))
def main():
    caps=load(BASE/'REGISTRY/reality_debt_caps.yaml'); suite=load(BASE/'CALIBRATION/metabolic_calibration_scenarios.yaml'); by={x['profile_id']:x for x in caps['profiles']}; weights=caps['consequence_weights']; errors=[]; rows=[]
    for c in suite.get('reality_debt_cases',[]):
        p=by[c['profile_id']]
        if not p['enabled']: observed='NOT_APPLICABLE'; total=0; warnings=[]; hard=[]
        else:
            total=sum(float(weights[e['class']])*float(e['age_hours']) for e in c['events']); counts={k:0 for k in weights}; warnings=[]; hard=[]
            for e in c['events']:
                cls=e['class']; counts[cls]+=1
                if float(e['age_hours'])>float(p['max_unresolved_age_hours'][cls]):
                    (hard if cls=='CRITICAL' else warnings).append(f'{cls}_AGE')
            for cls,n in counts.items():
                if n>int(p['max_unresolved_count'][cls]): (hard if cls=='CRITICAL' else warnings).append(f'{cls}_COUNT')
            if total>float(p['hard_total_rdu']) or hard: observed='BLOCK_NEW_CONSEQUENTIAL_AUTONOMY'
            elif total>=float(p['warning_total_rdu']) or warnings: observed='OBSERVED'
            else: observed='NORMAL'
        ok=observed==c['expected_disposition'];
        if not ok: errors.append(f"{c['id']}: expected {c['expected_disposition']}, got {observed}")
        rows.append({'id':c['id'],'profile_id':c['profile_id'],'total_rdu':round(total,4),'warning_guards':warnings,'hard_guards':hard,'observed':observed,'expected':c['expected_disposition'],'status':'PASS' if ok else 'FAIL'})
    out={'version':'0.3','evidence_class':'E2_SYNTHETIC','status':'PASS' if not errors else 'FAIL','results':rows,'errors':errors,'limitations':['Provisional profile thresholds.','No field validation.']}
    (BASE/'CALIBRATION/reality_debt_results.json').write_text(json.dumps(out,ensure_ascii=False,indent=2)+'\n',encoding='utf-8'); print(json.dumps(out,ensure_ascii=False,indent=2)); return 0 if not errors else 1
if __name__=='__main__': raise SystemExit(main())
