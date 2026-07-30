#!/usr/bin/env python3
"""Run the v0.3 synthetic Metabolic Cost and Reality Debt calibration suite.

Outputs E2-style synthetic evidence only. It does not calibrate real hardware,
human attention, or field outcomes.
"""
from __future__ import annotations
from pathlib import Path
import itertools, json, math, yaml
BASE=Path(__file__).resolve().parents[1]
PROFILE=BASE/'CALIBRATION/metabolic_calibration_profile.yaml'
SCENARIOS=BASE/'CALIBRATION/metabolic_calibration_scenarios.yaml'
OUT=BASE/'CALIBRATION/metabolic_calibration_results.json'

def load(p): return yaml.safe_load(p.read_text(encoding='utf-8'))
def phi(r,k): return r if r<=1 else 1+k*(r-1)**2

def score(costs,p,weights):
    parts={d:weights[d]*phi(float(costs[d])/float(p['soft_budgets'][d]),float(p['penalty_kappa'])) for d in p['dimensions']}
    return sum(parts.values()),parts

def hard_breaches(costs,p): return sorted(d for d in p['dimensions'] if float(costs[d])>float(p['hard_limits'][d]))
def decision(mc,avoided,p):
    emv=float(avoided)-mc; mroi=float(avoided)/(mc+float(p['epsilon']))
    return ('INVESTIGATE' if emv>float(p['decision_policy']['investigate_if_emv_gt']) and mroi>=float(p['decision_policy']['investigate_if_mroi_gte']) else 'HOLD'),emv,mroi

def variants(p):
    base=p['weights']; frac=float(p['weight_perturbation_fraction']); dims=p['dimensions']
    seen=set()
    for signs in itertools.product((1-frac,1+frac),repeat=len(dims)):
        raw={d:base[d]*signs[i] for i,d in enumerate(dims)}; total=sum(raw.values()); norm={d:raw[d]/total for d in dims}
        if min(norm.values())+1e-12 < float(p['minimum_weight']): continue
        key=tuple(round(norm[d],12) for d in dims)
        if key not in seen: seen.add(key); yield norm
    yield dict(base)

def main():
    p=load(PROFILE); suite=load(SCENARIOS); errors=[]; rows=[]
    if abs(sum(p['weights'].values())-1)>1e-9: errors.append('weights do not sum to 1')
    if any(v<float(p['minimum_weight']) for v in p['weights'].values()): errors.append('weight below minimum')
    vv=list(variants(p))
    # Monotonicity and hard-limit dominance.
    for d in p['dimensions']:
        zero={x:0 for x in p['dimensions']}; raised=dict(zero); raised[d]=p['soft_budgets'][d]*0.5
        if score(raised,p,p['weights'])[0]+1e-12 < score(zero,p,p['weights'])[0]: errors.append('non-monotonic '+d)
    for s in suite['scenarios']:
        costs=s['costs']; breaches=hard_breaches(costs,p)
        mc,parts=score(costs,p,p['weights'])
        if breaches:
            base='INADMISSIBLE'; emv=None; mroi=None; variant_decisions=[]; stability='NOT_APPLICABLE'; observed_hard='HARD_LIMIT_BREACH'
        else:
            base,emv,mroi=decision(mc,s['expected_avoided_mcu'],p)
            variant_decisions=sorted({decision(score(costs,p,wg)[0],s['expected_avoided_mcu'],p)[0] for wg in vv})
            stability='STABLE' if len(variant_decisions)==1 else 'UNSTABLE'; observed_hard='ADMISSIBLE'
            if s.get('protected_reserve_required'): base='HOLD'; variant_decisions=sorted(set(variant_decisions+['HOLD'])); stability='STABLE' if variant_decisions==['HOLD'] else stability
        ok=(base==s['expected_base_decision'] and stability==s['expected_stability'] and observed_hard==s['expected_hard_status'])
        if not ok: errors.append(f"{s['id']}: expected {s['expected_base_decision']}/{s['expected_stability']}/{s['expected_hard_status']}, got {base}/{stability}/{observed_hard}")
        rows.append({'id':s['id'],'held_out':bool(s.get('held_out')),'mc_exec':round(mc,6),'parts':{k:round(v,6) for k,v in parts.items()},'emv':None if emv is None else round(emv,6),'mroi':None if mroi is None else round(mroi,6),'hard_breaches':breaches,'base_decision':base,'variant_decisions':variant_decisions,'stability':stability,'status':'PASS' if ok else 'FAIL'})
    out={'version':'0.3','evidence_class':'E2_SYNTHETIC','profile_id':p['profile_id'],'status':'PASS' if not errors else 'FAIL','scenario_count':len(rows),'results':rows,'errors':errors,'limitations':['Synthetic inputs and expected avoided cost.','No field/hardware/human-attention calibration.','Scalar score cannot override hard invariants or protected reserve.']}
    OUT.write_text(json.dumps(out,ensure_ascii=False,indent=2)+'\n',encoding='utf-8'); print(json.dumps(out,ensure_ascii=False,indent=2)); return 0 if not errors else 1
if __name__=='__main__': raise SystemExit(main())
