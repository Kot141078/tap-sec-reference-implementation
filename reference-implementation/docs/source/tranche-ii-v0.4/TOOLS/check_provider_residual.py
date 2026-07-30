#!/usr/bin/env python3
from pathlib import Path
import json,yaml
BASE=Path(__file__).resolve().parents[1]; OUT=BASE/'ASSURANCE/provider_residual_state_results.json'
def classify(c):
    if not c.get('revocation_complete'): return 'UNKNOWN'
    if c.get('provider_attestation') and c.get('bounded_access_denied') is True: return 'PROVIDER_ATTESTED_DELETION'
    if c.get('bounded_access_denied') is True: return 'VERIFIED_INACCESSIBLE'
    if c.get('bounded_access_denied') is False: return 'QUARANTINED_RESIDUAL'
    return 'LOCALLY_UNREACHABLE'
def main():
    proto=yaml.safe_load((BASE/'REGISTRY/provider_residual_state_protocol.yaml').read_text()); cases=yaml.safe_load((BASE/'ASSURANCE/provider_residual_state_cases.yaml').read_text())['cases']; errors=[]; rows=[]
    outcomes={x['id'] for x in proto['outcomes']}
    for c in cases:
        got=classify(c); ok=got==c['expected']; rows.append({'id':c['id'],'actual':got,'expected':c['expected'],'pass':ok})
        if got not in outcomes or not ok: errors.append(c['id'])
    if not proto.get('forbidden_claims'): errors.append('no forbidden overclaim rules')
    result={'version':'0.4','status':'PASS' if not errors else 'FAIL','cases':rows,'errors':errors,'fixture':'FX-83','claim_limit':'No provider was contacted; physical deletion is not established.','evidence_class':'E2_SYNTHETIC_CLASSIFICATION'}
    OUT.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n'); print(json.dumps(result,ensure_ascii=False,indent=2)); return 0 if not errors else 1
if __name__=='__main__': raise SystemExit(main())
