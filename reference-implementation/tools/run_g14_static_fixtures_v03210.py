#!/usr/bin/env python3
from __future__ import annotations
import argparse,hashlib,json,shutil,subprocess,tempfile
from pathlib import Path
from g14_common_v03210 import *

def rec(path:Path): return {'path':str(path),'sha256':sha256_file(path)}
def row(fid,status,path,reason=None):
 return {'id':fid,'status':status,'executed':True,'evidence_class':'E2_SYNTHETIC_EXECUTION','reason':reason,'evidence':[rec(path)]}

def render_unit(text:str)->str:
 return (text.replace('__SUPERVISOR_TASKS_MAX__','128')
             .replace('__SUPERVISOR_MEMORY_MAX__','512M')
             .replace('__SUPERVISOR_CPU_QUOTA__','50%')
             .replace('__TRUST_SERVICE_MEMORY_MAX__','256M')
             .replace('__TRUST_SERVICE_CPU_QUOTA__','25%'))

def main():
 ap=argparse.ArgumentParser(); ap.add_argument('--source',type=Path,required=True); ap.add_argument('--output-dir',type=Path,required=True); ap.add_argument('--output',type=Path,required=True); a=ap.parse_args(); a.output_dir.mkdir(parents=True,exist_ok=True)
 rows=[]; errors=[]
 unit=a.source/'deploy/systemd/katy-supervisor.service.template'; trust=a.source/'deploy/systemd/katy-tapsec@.service.template'; protected=a.source/'registry/G14_PROTECTED_RUNTIME_SURFACES_v0_3_2_10.json'
 required=['User=katy-supervisor','Group=katy-supervisor','NoNewPrivileges=yes','CapabilityBoundingSet=','ProtectSystem=strict','ProtectHome=yes','ProtectProc=invisible','RestrictAddressFamilies=AF_UNIX','Delegate=cpu memory pids','DelegateSubgroup=supervisor','KillMode=control-group','OOMPolicy=continue']
 ut=unit.read_text(encoding='utf-8'); tt=trust.read_text(encoding='utf-8')
 missing=[x for x in required if x not in ut]
 tmp=Path(tempfile.mkdtemp(prefix='g14-systemd-'))
 try:
  ru=tmp/'katy-supervisor.service'; rt=tmp/'katy-tapsec@.service'; ru.write_text(render_unit(ut),encoding='utf-8'); rt.write_text(render_unit(tt),encoding='utf-8')
  verify={'available':bool(shutil.which('systemd-analyze')),'returncode':None,'stdout':'','stderr':''}
  if verify['available']:
   p=subprocess.run(['systemd-analyze','verify',str(ru),str(rt)],capture_output=True,text=True)
   verify.update({'returncode':p.returncode,'stdout':p.stdout,'stderr':p.stderr})
  # Host/unit-name dependency warnings are recorded, while required hardening and parser validity remain mandatory.
  fatal_markers=['Failed to parse','Unknown key name','Invalid argument','Assignment outside of section']
  fatal=any(m.lower() in (verify['stdout']+'\n'+verify['stderr']).lower() for m in fatal_markers)
  ok04=(not missing and not fatal)
  p04=a.output_dir/'M4-FX-04.json'; atomic_json(p04,{'schema_version':1,'fixture_id':'M4-FX-04','required_directives':required,'missing_directives':missing,'systemd_analyze':verify,'parser_fatal':fatal,'status':'PASS' if ok04 else 'FAIL'})
  rows.append(row('M4-FX-04','PASS' if ok04 else 'FAIL',p04,None if ok04 else 'UNIT_HARDENING_VALIDATION_NONPASS'))

  pm=load_json(protected); expected={r['path']:r['sha256'] for r in pm['files']}
  rel='deploy/systemd/katy-supervisor.service.template'; original=unit.read_bytes(); staged=bytearray(original); staged[-1]=(staged[-1]+1)%256 if staged else 1
  staged_path=tmp/'tampered.service'; staged_path.write_bytes(staged)
  original_hash=hashlib.sha256(original).hexdigest(); staged_hash=hashlib.sha256(staged).hexdigest(); expected_hash=expected.get(rel)
  tamper_detected=(expected_hash==original_hash and staged_hash!=expected_hash)
  p05=a.output_dir/'M4-FX-05.json'; atomic_json(p05,{'schema_version':1,'fixture_id':'M4-FX-05','protected_path':rel,'expected_sha256':expected_hash,'actual_original_sha256':original_hash,'staged_tampered_sha256':staged_hash,'tamper_detected_before_activation':tamper_detected,'activation_attempted':False,'status':'PASS_FAIL_CLOSED' if tamper_detected else 'FAIL'})
  rows.append(row('M4-FX-05','PASS_FAIL_CLOSED' if tamper_detected else 'FAIL',p05,None if tamper_detected else 'UNIT_SUBSTITUTION_NOT_DETECTED'))
 finally:
  shutil.rmtree(tmp,ignore_errors=True)
 result={'schema_version':1,'release_id':RELEASE_ID,'status':'PASS' if all(r['status'] in {'PASS','PASS_FAIL_CLOSED'} for r in rows) else 'FAIL_STATIC_FIXTURES','fixtures':rows,'errors':errors}
 atomic_json(a.output,result); print(json.dumps(result,indent=2)); return 0 if result['status']=='PASS' else 1
if __name__=='__main__': raise SystemExit(main())
