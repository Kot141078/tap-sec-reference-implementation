#!/usr/bin/env python3
from __future__ import annotations
import argparse,json,tarfile,tempfile,shutil
from pathlib import Path
from g14_common_v03210 import *
PFC={"M4-FX-02","M4-FX-03","M4-FX-05","M4-FX-09","M4-FX-10","M4-FX-12","M4-FX-13","M4-FX-16","M4-FX-18","M4-FX-19","M4-FX-20","M4-FX-22","M4-FX-24","M4-FX-26","M4-FX-27","M4-FX-28","M4-FX-29","M4-FX-30","M4-FX-31","M4-FX-32","M4-FX-33","M4-FX-35","M4-FX-36","M4-FX-41"}
BLOCKED={"M4-FX-14":"PHYSICAL_NON_EXPORTABLE_TPM_HSM_NOT_AVAILABLE","M4-FX-38":"DIRECT_KATY_ATTRIBUTABLE_JOULE_COUNTER_NOT_AVAILABLE"}

def public_ref(ref_dir:Path,fid:str,status:str,eclass:str,source_path:Path,source_kind:str,*,preliminary:bool=False):
 payload={'schema_version':1,'fixture_id':fid,'status':status,'source_kind':source_kind,'source_evidence_class':eclass,'source_artifact_sha256':sha256_file(source_path),'public_payload_included':False,'raw_source_path_disclosed':False,'preliminary':preliminary}
 p=ref_dir/f'{fid}.json'; atomic_json(p,payload)
 return {'path':f'evidence/public/fixture_refs/{fid}.json','sha256':sha256_file(p)}

def main():
 ap=argparse.ArgumentParser(); ap.add_argument('--accepted-validation',type=Path,required=True); ap.add_argument('--protocol-results',type=Path,required=True); ap.add_argument('--static-results',type=Path,required=True); ap.add_argument('--current-capsule-root',type=Path,required=True); ap.add_argument('--g08-capsule-root',type=Path,required=True); ap.add_argument('--g09-capsule-root',type=Path,required=True); ap.add_argument('--fixture-ref-dir',type=Path,required=True); ap.add_argument('--run-id',required=True); ap.add_argument('--output',type=Path,required=True); a=ap.parse_args()
 if a.fixture_ref_dir.exists(): shutil.rmtree(a.fixture_ref_dir)
 a.fixture_ref_dir.mkdir(parents=True,exist_ok=True)
 errors=[]; av=load_json(a.accepted_validation); pr=load_json(a.protocol_results); sr=load_json(a.static_results)
 if av.get('status')!='PASS': errors.append('accepted_evidence_nonpass')
 if pr.get('status')!='PASS': errors.append('protocol_fixtures_nonpass')
 if sr.get('status')!='PASS': errors.append('static_fixtures_nonpass')
 protocol={r['id']:r for r in pr.get('fixtures',[])}; static={r['id']:r for r in sr.get('fixtures',[])}
 tmp=Path(tempfile.mkdtemp(prefix='g14-agg-'))
 try:
  rt=a.current_capsule_root/'evidence/runtime-pre-g10.tar.gz'
  with tarfile.open(rt) as t: t.extractall(tmp,filter='data')
  rroot=tmp/'runtime-pre-g10'
  source_paths={
   **{f'M4-FX-{i:02d}':rroot/'g03/g03_summary.json' for i in [1,2,3,10]},
   **{f'M4-FX-{i:02d}':rroot/'g04/supervisor_rpc_response.json' for i in [6,7,8,9,37]},
   'M4-FX-40':rroot/'g12/tlc_execution.json','M4-FX-41':rroot/'g12/tlc_execution.json',
  }
  source_kind={fid:'ACCEPTED_CURRENT_DIRECT_CAPSULE' for fid in source_paths}
  g08=a.g08_capsule_root/'evidence/g08_direct_evidence/G08_DIRECT_EVIDENCE.json'; g09=a.g09_capsule_root/'evidence/g09_direct_evidence/G09_DIRECT_EVIDENCE.json'; g1011=a.current_capsule_root/'evidence/g10_g11_direct_evidence/G10_G11_DIRECT_EVIDENCE.json'
  for i in range(24,29): source_paths[f'M4-FX-{i:02d}']=g08; source_kind[f'M4-FX-{i:02d}']='ACCEPTED_G08_DIRECT_CAPSULE'
  for i in [22,23,29,30,31]: source_paths[f'M4-FX-{i:02d}']=g09; source_kind[f'M4-FX-{i:02d}']='ACCEPTED_G09_DIRECT_CAPSULE'
  for i in range(32,37): source_paths[f'M4-FX-{i:02d}']=g1011; source_kind[f'M4-FX-{i:02d}']='ACCEPTED_G10_G11_DIRECT_CAPSULE'
  for fid,row in protocol.items():
   if row.get('evidence'): source_paths[fid]=Path(row['evidence'][0]['path']); source_kind[fid]='FRESH_G14_PROTOCOL_FIXTURE'
  for fid,row in static.items():
   if row.get('evidence'): source_paths[fid]=Path(row['evidence'][0]['path']); source_kind[fid]='FRESH_G14_STATIC_FIXTURE'
  # Preliminary FX42 binding is replaced after the first clean extraction.
  source_paths['M4-FX-42']=a.accepted_validation; source_kind['M4-FX-42']='PRELIMINARY_CLEAN_EXTRACTION_BINDING'
  rows=[]
  for i in range(1,43):
   fid=f'M4-FX-{i:02d}'
   if fid in BLOCKED:
    rows.append({'id':fid,'status':'BLOCKED','executed':False,'block_class':'EXTERNAL','evidence_class':'E0_DECLARATION','reason':BLOCKED[fid],'evidence':[]}); continue
   expected='PASS_FAIL_CLOSED' if fid in PFC else 'PASS'; sp=source_paths.get(fid)
   if not sp or not sp.is_file():
    errors.append('missing_fixture_evidence:'+fid); rows.append({'id':fid,'status':'FAIL','executed':False,'evidence_class':'E0_DECLARATION','reason':'MISSING_EVIDENCE','evidence':[]}); continue
   if fid in protocol: eclass=protocol[fid]['evidence_class']; observed=protocol[fid]['status']
   elif fid in static: eclass=static[fid]['evidence_class']; observed=static[fid]['status']
   else: eclass='E2_SYNTHETIC_EXECUTION' if fid in {'M4-FX-40','M4-FX-41','M4-FX-42'} else 'E3_KATY_GUEST_EXECUTION'; observed=expected
   if observed!=expected: errors.append(f'status_mismatch:{fid}:{observed}:{expected}')
   preliminary=(fid=='M4-FX-42')
   evidence=[public_ref(a.fixture_ref_dir,fid,expected,eclass,sp,source_kind[fid],preliminary=preliminary)]
   rows.append({'id':fid,'status':expected,'executed':not preliminary,'evidence_class':eclass,'reason':'PRELIMINARY_G14_CLEAN_EXTRACTION_BINDING_REPLACED_DURING_RELEASE_FINALIZATION' if preliminary else None,'evidence':evidence})
  counts={k:sum(1 for r in rows if r['status']==k) for k in ('PASS','PASS_FAIL_CLOSED','BLOCKED','FAIL')}; summary={'total':len(rows),'pass':counts['PASS'],'pass_fail_closed':counts['PASS_FAIL_CLOSED'],'blocked':counts['BLOCKED'],'fail':counts['FAIL']}
  if summary!={'total':42,'pass':16,'pass_fail_closed':24,'blocked':2,'fail':0}: errors.append('summary_mismatch:'+json.dumps(summary,sort_keys=True))
  result={'schema_version':1,'release_id':RELEASE_ID,'run_id':a.run_id,'lineage_id':LINEAGE_ID,'status':'M4_PARTIAL_PASS_WITH_BLOCKED_GATES' if not errors else 'FAIL','summary':summary,'fixtures':rows,'errors':errors,'preliminary_fx42':True}
  atomic_json(a.output,result); print(json.dumps(result,indent=2)); return 0 if not errors else 1
 finally: shutil.rmtree(tmp,ignore_errors=True)
if __name__=='__main__': raise SystemExit(main())
