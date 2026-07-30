#!/usr/bin/env python3
from pathlib import Path
import hashlib,json
BASE=Path(__file__).resolve().parents[1]
def sha(p):
    h=hashlib.sha256();
    with p.open('rb') as f:
        for c in iter(lambda:f.read(1<<20),b''): h.update(c)
    return h.hexdigest()
def main():
    files=[]
    for p in sorted(BASE.rglob('*')):
        if not p.is_file() or p.name=='MANIFEST.json' or '__pycache__' in p.parts or p.suffix in {'.pyc','.pyo'}: continue
        files.append({'name':p.relative_to(BASE).as_posix(),'sha256':sha(p),'bytes':p.stat().st_size})
    qa=json.loads((BASE/'QA_REPORT.json').read_text()); rev=[]
    for name,eclass in [('DEEPSEEK_REVIEW_R1.md','E1'),('DEEPSEEK_REVIEW_R2.md','E1_CORRELATED'),('DEEPSEEK_REVIEW_R3.md','E1_CORRELATED')]:
        p=BASE/'REVIEW_SOURCE'/name; rev.append({'file':p.relative_to(BASE).as_posix(),'sha256':sha(p),'evidence_class':eclass})
    m={'package':'CUMULATIVE_METABOLIC_DEFENSE_TRANCHE_II_v0_4','version':'0.4','status':'PRE_NORMATIVE_NOT_PRODUCTION_READY','manifest_authentication':'UNSIGNED_NOT_EXTERNALLY_ANCHORED','safety_scope':{'owned_systems_only':True,'third_party_targeting':False,'real_credentials':False,'live_payloads':False,'external_propagation':False,'autonomous_retaliation':False},'review_sources':rev,'release_evidence':{'file':'RELEASE_EVIDENCE.json','sha256':sha(BASE/'RELEASE_EVIDENCE.json'),'verification':'ASSURANCE/release_evidence_verification.json'},'qa':{'file':'QA_REPORT.json','status':qa.get('status'),'normative_readiness':qa.get('normative_readiness'),'blocked_gates':qa.get('blocked_gates',[])},'files':files}
    (BASE/'MANIFEST.json').write_text(json.dumps(m,ensure_ascii=False,indent=2)+'\n'); print(f'wrote {len(files)} records')
if __name__=='__main__': main()
