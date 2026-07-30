#!/usr/bin/env python3
from __future__ import annotations
import argparse,json,subprocess,sys,tarfile,tempfile,zipfile
from pathlib import Path
from g14_common_v03210 import *

def extract_capsule(z:Path,d:Path):
 with zipfile.ZipFile(z) as a: a.extractall(d)
 roots=[p for p in d.iterdir() if p.is_dir()]
 return roots[0] if len(roots)==1 else d

def run(cmd,cwd):
 p=subprocess.run(cmd,cwd=cwd,capture_output=True,text=True)
 return {"command":cmd,"returncode":p.returncode,"stdout":p.stdout,"stderr":p.stderr}

def main():
 ap=argparse.ArgumentParser(); ap.add_argument('--source',type=Path,required=True); ap.add_argument('--g08',type=Path,required=True); ap.add_argument('--g09',type=Path,required=True); ap.add_argument('--current',type=Path,required=True); ap.add_argument('--baseline',type=Path,required=True); ap.add_argument('--run-id',required=True); ap.add_argument('--output',type=Path,required=True); a=ap.parse_args()
 errors=[]; checks={}; tmp=Path(tempfile.mkdtemp(prefix='g14-accepted-'))
 try:
  roots={}
  for key,z in [('g08',a.g08),('g09',a.g09),('current',a.current),('baseline',a.baseline)]:
   d=tmp/key; d.mkdir(); roots[key]=extract_capsule(z,d); e=verify_manifest(roots[key],'CAPSULE_MANIFEST.json'); checks[key+'_manifest']={'errors':e,'status':'PASS' if not e else 'FAIL'}; errors+=e
  src=a.source.resolve()
  # Direct validators are authoritative admission checks.
  g08=run([sys.executable,'tools/validate_g08_direct_v0327.py',str(roots['g08']/'evidence/g08_direct_evidence'),'--run-id','katy_m4_g08_pidfd_qmp_repair_resume_20260728_064229','--output',str(tmp/'g08-evidence.json'),'--validation-output',str(tmp/'g08-validation.json')],src)
  g09=run([sys.executable,'tools/validate_g09_direct_v0328.py',str(roots['g09']/'evidence/g09_direct_evidence'),'--run-id','katy_m4_g09_durable_lease_topology_closure_20260728_160317','--output',str(tmp/'g09-evidence.json'),'--validation-output',str(tmp/'g09-validation.json')],src)
  g1011=run([sys.executable,'tools/validate_g10_g11_direct_v0329.py',str(roots['current']/'evidence/g10_g11_direct_evidence'),'--run-id','katy_m4_g10_g11_live_freeze_memory_closure_20260728_193612','--output',str(tmp/'g1011-evidence.json'),'--validation-output',str(tmp/'g1011-validation.json')],src)
  checks.update({'g08_validator':g08,'g09_validator':g09,'g10_g11_validator':g1011})
  for k,r in [('g08',g08),('g09',g09),('g10_g11',g1011)]:
   if r['returncode']!=0: errors.append(k+'_validator_nonpass')
  # Current direct G03/G04/G12 and non-interference summaries.
  rr=load_json(roots['current']/'reports/M4_RUN_REPORT.json')
  required={'g02':'PASS','g03':'PASS','g04':'PASS','g12':'PASS'}
  for key,want in required.items():
   got=rr.get(key,{}).get('status') if isinstance(rr.get(key),dict) else rr.get(key)
   if got!=want: errors.append(f'current_{key}:{got}')
  ni=load_json(roots['current']/'reports/NON_INTERFERENCE.json')
  if any(bool(ni.get(k)) for k in ('host_reboot','host_power_cut','host_clock_mutation','publish_push_send_upload')): errors.append('non_interference_violation')
  # Baseline claim-boundary evidence; wrong-context is intentionally NOT accepted here.
  tp=load_json(roots['baseline']/'CONTROL_EVIDENCE/tpm_probe.json')
  en=load_json(roots['baseline']/'CONTROL_EVIDENCE/energy_measurement.json')
  rw=load_json(roots['baseline']/'CONTROL_EVIDENCE/remote_witness_chain.json')
  if tp.get('claim_class')!='VTPM_EMULATED' or tp.get('physical_hardware_root') is not False or not tp.get('sealed_round_trip') or tp.get('pcr_policy_negative')!='DENIED': errors.append('baseline_vtpm_boundary_invalid')
  if en.get('energy_status')!='ENERGY_UNAVAILABLE' or en.get('joules') is not None: errors.append('baseline_energy_honesty_invalid')
  if rw.get('failure_domain_claim')!='REMOTE_WITNESS_SAME_PHYSICAL_HOST' or not rw.get('same_host_protocol_chain_verified'): errors.append('baseline_remote_protocol_invalid')
  result={'schema_version':1,'release_id':RELEASE_ID,'run_id':a.run_id,'lineage_id':LINEAGE_ID,'status':'PASS' if not errors else 'FAIL_ACCEPTED_EVIDENCE','errors':errors,'checks':checks,'accepted_gates':['M4-G02','M4-G03','M4-G04','M4-G08','M4-G09','M4-G10','M4-G11','M4-G12'],'claim_boundary':{'capsules_are_predecessor':False,'physical_gates_closed':False,'wrong_tpm_context_closed_here':False},'disclosure_class':'INTERNAL_VALIDATION_WITH_EXECUTION_PATHS','public_copy_allowed':False}
  atomic_json(a.output,result); print(json.dumps(result,indent=2)); return 0 if not errors else 1
 finally:
  import shutil; shutil.rmtree(tmp,ignore_errors=True)
if __name__=='__main__': raise SystemExit(main())
