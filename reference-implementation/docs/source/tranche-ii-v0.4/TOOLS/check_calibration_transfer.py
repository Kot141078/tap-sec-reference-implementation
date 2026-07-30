#!/usr/bin/env python3
from pathlib import Path
import json,yaml
BASE=Path(__file__).resolve().parents[1]; OUT=BASE/'CALIBRATION/calibration_transfer_results.json'
def classify(s,t):
    keys=['node','cpu','workload','sensor','consequence']
    return 'ACCEPT_SAME_ENVELOPE' if all(s.get(k)==t.get(k) for k in keys) else 'REQUIRES_RECALIBRATION'
def main():
    d=yaml.safe_load((BASE/'CALIBRATION/calibration_transfer_cases.yaml').read_text()); rows=[]; errors=[]
    for c in d['cases']:
        got=classify(c['source'],c['target']); ok=got==c['expected']; rows.append({'id':c['id'],'expected':c['expected'],'actual':got,'pass':ok})
        if not ok: errors.append(c['id'])
    result={'version':'0.4','status':'PASS' if not errors else 'FAIL','cases':rows,'errors':errors,'fixture':'FX-79','limitations':['Reference comparison uses declared fingerprints; deployment approval still requires operator review and held-out tests.']}
    OUT.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n'); print(json.dumps(result,ensure_ascii=False,indent=2)); return 0 if not errors else 1
if __name__=='__main__': raise SystemExit(main())
