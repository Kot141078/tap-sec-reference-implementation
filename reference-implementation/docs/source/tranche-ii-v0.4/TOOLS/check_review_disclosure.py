#!/usr/bin/env python3
"""Heuristic review-disclosure scanner. Manual publication review remains mandatory."""
from pathlib import Path
import argparse,json,re,yaml
BASE=Path(__file__).resolve().parents[1]
def classification(text):
    m=re.search(r'(?im)^classification:\s*["\']?([A-Z_]+)',text); return m.group(1) if m else 'UNDECLARED'
def main():
    ap=argparse.ArgumentParser(); ap.add_argument('paths',nargs='+'); ap.add_argument('--output',default=str(BASE/'REVIEW_SAMPLES/disclosure_test_results.json')); a=ap.parse_args()
    reg=yaml.safe_load((BASE/'REGISTRY/review_disclosure_rules.yaml').read_text()); patterns=reg.get('high_confidence_patterns',reg.get('block_patterns',[])); rows=[]; blocked=[]
    for raw in a.paths:
        p=Path(raw); p=p if p.is_absolute() else BASE/p; text=p.read_text(encoding='utf-8',errors='replace'); hits=[]
        for r in patterns:
            if re.search(r['regex'],text): hits.append(r['id'])
        cls=classification(text); may=bool(reg.get('classifications',{}).get(cls,{}).get('may_publish',False))
        status='BLOCK' if hits or cls=='RESTRICTED' else ('HEURISTIC_PASS_MANUAL_REVIEW_REQUIRED' if may else 'HOLD_FOR_CLASSIFICATION_OR_MANUAL_REVIEW')
        rows.append({'path':str(p.relative_to(BASE)) if p.is_relative_to(BASE) else str(p),'classification':cls,'pattern_hits':hits,'status':status})
        if status=='BLOCK': blocked.append(str(p))
    out={'version':'0.3','status':'BLOCK' if blocked else 'PASS_WITH_MANUAL_REVIEW_REQUIRED','files':rows,'blocked_files':blocked,'limitation':'Regex cannot prove safe publication or absence of sensitive semantics.'}
    op=Path(a.output); op.parent.mkdir(parents=True,exist_ok=True); op.write_text(json.dumps(out,ensure_ascii=False,indent=2)+'\n'); print(json.dumps(out,ensure_ascii=False,indent=2)); return 1 if blocked else 0
if __name__=='__main__': raise SystemExit(main())
