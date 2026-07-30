#!/usr/bin/env python3
from __future__ import annotations
from pathlib import Path
from datetime import datetime,timezone
import hashlib,json,os,platform
BASE=Path(__file__).resolve().parents[1]; OUT=BASE/'RELEASE_EVIDENCE.json'
def sha(p):
    h=hashlib.sha256();
    with p.open('rb') as f:
        for c in iter(lambda:f.read(1<<20),b''): h.update(c)
    return h.hexdigest()
def ref(p): return {'path':p.relative_to(BASE).as_posix(),'sha256':sha(p)}
def env():
    cpu='unknown'
    try:
        for line in Path('/proc/cpuinfo').read_text(errors='ignore').splitlines():
            if line.lower().startswith('model name'): cpu=line.split(':',1)[1].strip(); break
    except Exception: pass
    return {'platform':platform.platform(),'machine':platform.machine(),'python':platform.python_version(),'cpu_model':cpu,'logical_cpu_count':os.cpu_count()}
def main():
    checker_paths=sorted(BASE.glob('TOOLS/*.py'))+[BASE/'FORMAL/run_tlc_fx13.sh']
    input_patterns=['REGISTRY/*.yaml','SCHEMAS/*.json','CALIBRATION/*scenarios.yaml','CALIBRATION/*cases.yaml','ASSURANCE/*cases.yaml','FORMAL/FX13_*']
    inputs=[]
    for pat in input_patterns:
        for p in sorted(BASE.glob(pat)):
            if p.is_file() and p.name not in {'tlc_run_results.json','tlc_gate_result.json'}: inputs.append(p)
    # de-duplicate
    inputs=list(dict.fromkeys(inputs))
    result_paths=[BASE/'REFERENCE_CHECKS.json',BASE/'CALIBRATION/node_calibration_record.json',BASE/'CALIBRATION/node_calibration_node_results.json',BASE/'ASSURANCE/trusted_kernel_results.json',BASE/'ASSURANCE/threat_implementation_map_results.json',BASE/'ASSURANCE/zone0_emergency_results.json',BASE/'ASSURANCE/provider_residual_state_results.json',BASE/'ASSURANCE/reviewer_dependency_results.json',BASE/'ASSURANCE/witness_external_audit_results.json',BASE/'FORMAL/tlc_gate_result.json']
    missing=[str(p) for p in checker_paths+inputs+result_paths if not p.exists()]
    if missing: raise SystemExit(f'missing release-evidence inputs: {missing}')
    e=env(); esha=hashlib.sha256(json.dumps(e,sort_keys=True,separators=(',',':')).encode()).hexdigest(); formal=json.loads((BASE/'FORMAL/tlc_gate_result.json').read_text())
    data={'version':'0.4','release_id':'CUMULATIVE_METABOLIC_DEFENSE_TRANCHE_II_v0_4','executed_at':datetime.now(timezone.utc).isoformat(),'environment':{'fingerprint':e,'sha256':esha},'checker_sources':[ref(p) for p in checker_paths],'inputs':[ref(p) for p in inputs],'results':[ref(p) for p in result_paths],'formal_gate':{'status':formal.get('status'),'gate_passed':formal.get('gate_passed'),'inputs_sha256':formal.get('inputs_sha256'),'tool':formal.get('tool')},'limitations':['Hash binding proves byte identity, not semantic correctness.','Environment fingerprint is descriptive and not hardware attestation.','Manifest and release root remain unauthenticated until externally signed or timestamped.']}
    OUT.write_text(json.dumps(data,ensure_ascii=False,indent=2)+'\n'); print(json.dumps({'status':'WROTE','checker_count':len(checker_paths),'input_count':len(inputs),'result_count':len(result_paths),'environment_sha256':esha},indent=2)); return 0
if __name__=='__main__': raise SystemExit(main())
