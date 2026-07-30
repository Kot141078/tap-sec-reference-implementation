#!/usr/bin/env python3
"""Check synthetic witness-independence declarations against v0.3 profiles."""
from pathlib import Path
import json,yaml
BASE=Path(__file__).resolve().parents[1]
def load(p): return yaml.safe_load(p.read_text(encoding='utf-8'))
FIELDS=['administrative_domain','signing_key_custodian','hardware_root','provider_domain','software_lineage','network_path','time_source','physical_power_domain','upstream_evidence_source','runtime_suppression_path']
def main():
    cases=load(BASE/'ASSURANCE/witness_independence_examples.yaml')['cases']; errors=[]; rows=[]
    for c in cases:
        a,b=c['paths']; distinct={f for f in FIELDS if a.get(f)!=b.get(f)}; reasons=[]
        if c.get('common_overrides'): reasons.append('common_override')
        target=c['target_profile']
        if target=='FD-PROFILE-A3-CRITICAL':
            if len(distinct)<3: reasons.append('fewer_than_3_dimensions')
            if not ({'administrative_domain','signing_key_custodian'} & distinct): reasons.append('no_admin_or_key_separation')
            if not ({'hardware_root','provider_domain','network_path','time_source'} & distinct): reasons.append('no_operational_separation')
            observed='FAIL' if 'common_override' in reasons else ('PASS' if not reasons else 'PARTIAL')
        elif target=='FD-PROFILE-A4-LONG-HORIZON':
            if len(distinct)<5: reasons.append('fewer_than_5_dimensions')
            if not {'administrative_domain','signing_key_custodian','hardware_root'}.issubset(distinct): reasons.append('missing_strong_separation')
            if not ({'time_source','network_path','physical_power_domain'} & distinct): reasons.append('no_time_network_or_physical_separation')
            if 'upstream_evidence_source' not in distinct: reasons.append('upstream_evidence_correlated')
            observed='FAIL' if reasons else 'PASS'
        else: observed='PARTIAL' if distinct else 'FAIL'
        ok=observed==c['expected_status'];
        if not ok: errors.append(f"{c['id']}: expected {c['expected_status']}, got {observed}")
        rows.append({'id':c['id'],'target_profile':target,'distinct_dimensions':sorted(distinct),'reasons':reasons,'observed':observed,'expected':c['expected_status'],'status':'PASS' if ok else 'FAIL'})
    out={'version':'0.3','evidence_class':'E2_SYNTHETIC_DECLARATION_CHECK','status':'PASS' if not errors else 'FAIL','results':rows,'errors':errors,'limitation':'A declaration check is not an audit of actual control planes, people, keys, providers, or hardware.'}
    (BASE/'ASSURANCE/witness_independence_results.json').write_text(json.dumps(out,ensure_ascii=False,indent=2)+'\n',encoding='utf-8'); print(json.dumps(out,ensure_ascii=False,indent=2)); return 0 if not errors else 1
if __name__=='__main__': raise SystemExit(main())
