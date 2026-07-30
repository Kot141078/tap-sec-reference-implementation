#!/usr/bin/env python3
from __future__ import annotations
import argparse,json,os,shutil,subprocess,tempfile,time,hashlib
from pathlib import Path
from uuid import uuid4
from g14_common_v03210 import *
from g14_fx12_v03212 import execute_dual_swtpm
from validate_fx12_dual_swtpm_v03212 import validate as validate_fx12_record

def ev(path): return [{'path':str(path),'sha256':sha256_file(path)}]
def row(fid,status,eclass,path,reason=None): return {'id':fid,'status':status,'executed':status!='BLOCKED','evidence_class':eclass,'reason':reason,'evidence':ev(path) if path else [],**({'block_class':'EXTERNAL'} if status=='BLOCKED' else {})}
def remote_fixtures(out:Path):
 from tapsec.m4.key_provider import SoftwareEd25519KeyProvider
 from tapsec.m4.remote_client import InProcessRemoteTransport,RemoteWitnessClient,RemoteUnavailable
 from tapsec.m4.remote_protocol import CertificatePinMismatch,RequestIdConflict,SequenceRegression,SequenceRootConflict
 from tapsec.m4.remote_server import RemoteWitnessServer
 client_key=SoftwareEd25519KeyProvider.generate(key_id='g14-client'); remote_key=SoftwareEd25519KeyProvider.generate(key_id='g14-remote'); node=uuid4()
 server=RemoteWitnessServer(lineage_id=LINEAGE_ID,node_id=node,pinned_client_certificate_fingerprint='1'*64,client_verifier=client_key,remote_signer=remote_key,remote_host_identity_hash='2'*64)
 transport=InProcessRemoteTransport(server,client_certificate_fingerprint='1'*64,server_certificate_fingerprint='3'*64)
 client=RemoteWitnessClient(lineage_id=LINEAGE_ID,node_id=node,boot_id=uuid4(),anchor_document_hash='4'*64,signer=client_key,remote_verifier=remote_key,transport=transport,pinned_server_certificate_fingerprint='3'*64)
 results={}
 # FX16 server pin mismatch and client pin mismatch.
 try:
  RemoteWitnessClient(lineage_id=LINEAGE_ID,node_id=node,boot_id=uuid4(),anchor_document_hash='4'*64,signer=client_key,remote_verifier=remote_key,transport=transport,pinned_server_certificate_fingerprint='9'*64); pin=False
 except CertificatePinMismatch: pin=True
 results['M4-FX-16']={'pin_mismatch_rejected':pin}
 # FX17 exact retry cached, modified request-id conflict.
 req=client.build_request(local_witness_sequence=0,local_witness_root='a'*64,prior_remote_receipt=None); r1=client.append(req); r2=client.append(req)
 from tapsec.m4.remote_protocol import RemoteAppendPayload
 modified=RemoteAppendPayload(**req.model_dump(exclude={'client_signature','local_witness_root'}),local_witness_root='b'*64).signed(client_key)
 conflict=False
 try: client.append(modified)
 except RequestIdConflict: conflict=True
 results['M4-FX-17']={'exact_retry_same_receipt':r1==r2,'modified_replay_rejected':conflict,'records':len(server.store.records)}
 # FX18/19 use fresh stack to avoid prior-receipt ambiguity.
 req1=client.build_request(local_witness_sequence=1,local_witness_root='c'*64,prior_remote_receipt=r1); rr=client.append(req1)
 reg=conf=False
 try: client.append(client.build_request(local_witness_sequence=0,local_witness_root='d'*64,prior_remote_receipt=rr))
 except SequenceRegression: reg=True
 try: client.append(client.build_request(local_witness_sequence=1,local_witness_root='e'*64,prior_remote_receipt=rr))
 except SequenceRootConflict: conf=True
 results['M4-FX-18']={'sequence_regression_rejected':reg}; results['M4-FX-19']={'same_sequence_root_conflict_rejected':conf}
 # FX20 required remote unavailable: critical commit remains disallowed.
 transport.available=False
 health=client.health(retained_receipt=rr,local_witness_sequence=1)
 results['M4-FX-20']={'state':str(health.state),'critical_commit_allowed':health.critical_commit_allowed,'append_allowed':health.append_allowed}
 transport.available=True
 # FX21 lost response recovery exact lookup, no duplicate.
 req2=client.build_request(local_witness_sequence=2,local_witness_root='f'*64,prior_remote_receipt=rr); before=len(server.store.records); transport.drop_next_response_after_append=True; rec=client.append_with_recovery(req2); after=len(server.store.records)
 results['M4-FX-21']={'receipt_request_matches':str(rec.request_id)==str(req2.request_id),'record_delta':after-before,'duplicate_effect':after-before!=1}
 rows=[]
 for i in range(16,22):
  fid=f'M4-FX-{i:02d}'; p=out/f'{fid}.json'; atomic_json(p,{'schema_version':1,'fixture_id':fid,'evidence_class':'E2_SYNTHETIC_EXECUTION','failure_domain_claim':'REMOTE_WITNESS_SAME_PHYSICAL_HOST',**results[fid]})
  ok=all(v is True or v is False and k in {'critical_commit_allowed','append_allowed','duplicate_effect'} or isinstance(v,(str,int)) for k,v in results[fid].items())
  # explicit semantic checks
  if i==16: passed=results[fid]['pin_mismatch_rejected']
  elif i==17: passed=results[fid]['exact_retry_same_receipt'] and results[fid]['modified_replay_rejected'] and results[fid]['records']==1
  elif i==18: passed=results[fid]['sequence_regression_rejected']
  elif i==19: passed=results[fid]['same_sequence_root_conflict_rejected']
  elif i==20: passed=not results[fid]['critical_commit_allowed'] and not results[fid]['append_allowed']
  else: passed=results[fid]['receipt_request_matches'] and results[fid]['record_delta']==1 and not results[fid]['duplicate_effect']
  status=('PASS_FAIL_CLOSED' if i in {16,18,19,20} else 'PASS') if passed else 'FAIL'
  rows.append(row(fid,status,'E2_SYNTHETIC_EXECUTION',p,None if passed else 'REMOTE_PROTOCOL_EXPECTATION_NOT_OBSERVED'))
 return rows

def dual_swtpm(out:Path):
 required=['swtpm','tpm2_startup','tpm2_getcap','tpm2_createprimary','tpm2_create','tpm2_load','tpm2_unseal','tpm2_evictcontrol','tpm2_flushcontext']
 found={x:shutil.which(x) for x in required}
 record={'schema_version':1,'fixture_id':'M4-FX-12','tools':found,'evidence_class':'E2_SYNTHETIC_EXECUTION','physical_hardware_root_claimed':False,'repair_revision':'v0.3.2.12'}
 if not all(found.values()):
  record.update({'status':'FAIL','reason':'LOCAL_DUAL_SWTPM_TOOLCHAIN_UNAVAILABLE','missing_tools':[k for k,v in found.items() if not v]})
  p=out/'M4-FX-12.json'; atomic_json(p,record)
  return row('M4-FX-12','FAIL','E2_SYNTHETIC_EXECUTION',p,'LOCAL_DUAL_SWTPM_TOOLCHAIN_UNAVAILABLE')
 result=execute_dual_swtpm({k:str(v) for k,v in found.items()})
 record.update(result)
 validation_errors=validate_fx12_record(record)
 record['direct_validator_status']='PASS' if not validation_errors else 'FAIL'
 record['direct_validator_errors']=validation_errors
 p=out/'M4-FX-12.json'; atomic_json(p,record)
 passed=result.get('status')=='PASS_FAIL_CLOSED' and not validation_errors
 return row('M4-FX-12','PASS_FAIL_CLOSED' if passed else 'FAIL','E2_SYNTHETIC_EXECUTION',p,None if passed else str(result.get('reason') or ('FX12_DIRECT_VALIDATOR_NONPASS:' + ','.join(validation_errors)) or 'DUAL_SWTPM_WRONG_CONTEXT_EXPECTATION_NOT_OBSERVED'))

def main():
 ap=argparse.ArgumentParser(); ap.add_argument('--baseline-capsule-root',type=Path,required=True); ap.add_argument('--baseline-run-id',required=True); ap.add_argument('--run-id',required=True); ap.add_argument('--output-dir',type=Path,required=True); ap.add_argument('--output',type=Path,required=True); a=ap.parse_args(); a.output_dir.mkdir(parents=True,exist_ok=True)
 rows=[]
 # Baseline direct vTPM and energy claim-boundary rows.
 b=a.baseline_capsule_root
 tpm=load_json(b/'CONTROL_EVIDENCE/tpm_probe.json'); neg=load_json(b/'CONTROL_EVIDENCE/tpm_negative_results.json'); energy=load_json(b/'CONTROL_EVIDENCE/energy_measurement.json')
 for fid,status,payload in [
  ('M4-FX-11','PASS',{'claim_class':tpm.get('claim_class'),'physical_hardware_root':tpm.get('physical_hardware_root'),'sealed_round_trip':tpm.get('sealed_round_trip')}),
  ('M4-FX-13','PASS_FAIL_CLOSED',{'pcr_policy_negative':neg.get('pcr_policy_negative')}),
  ('M4-FX-15','PASS',{'claim_class':tpm.get('claim_class'),'physical_hardware_root':False}),
  ('M4-FX-39','PASS',{'energy_status':energy.get('energy_status'),'joules':energy.get('joules'),'tdp_substitution_used':False})]:
   p=a.output_dir/f'{fid}.json'; atomic_json(p,{'schema_version':1,'fixture_id':fid,'evidence_class':'E3_KATY_GUEST_EXECUTION','source_run_id':a.baseline_run_id,**payload})
   good=(fid=='M4-FX-11' and payload['claim_class']=='VTPM_EMULATED' and payload['physical_hardware_root'] is False and payload['sealed_round_trip']) or (fid=='M4-FX-13' and payload['pcr_policy_negative']=='DENIED') or (fid=='M4-FX-15' and payload['claim_class']=='VTPM_EMULATED') or (fid=='M4-FX-39' and payload['energy_status']=='ENERGY_UNAVAILABLE' and payload['joules'] is None)
   rows.append(row(fid,status if good else 'FAIL','E3_KATY_GUEST_EXECUTION',p,None if good else 'BASELINE_CLAIM_BOUNDARY_INVALID'))
 fx12_row=dual_swtpm(a.output_dir); rows.append(fx12_row)
 # Contractual fail-fast: FX16-FX21 MUST NOT execute after any FX12 non-PASS.
 if fx12_row['status'] not in {'PASS','PASS_FAIL_CLOSED'}:
  result={'schema_version':1,'release_id':RELEASE_ID,'run_id':a.run_id,'lineage_id':LINEAGE_ID,'status':'FAIL_PROTOCOL_FIXTURES','terminal_fixture':'M4-FX-12','runner_short_circuited_after_fx12_nonpass':True,'fixtures':rows,'claim_boundary':{'same_host_remote_closes_G05_G06':False,'vtpm_closes_G07':False,'energy_unavailable_closes_G13':False}}
  atomic_json(a.output,result); print(json.dumps(result,indent=2)); return 1
 rows.extend(remote_fixtures(a.output_dir))
 result={'schema_version':1,'release_id':RELEASE_ID,'run_id':a.run_id,'lineage_id':LINEAGE_ID,'status':'PASS' if all(x['status'] in {'PASS','PASS_FAIL_CLOSED'} for x in rows) else 'FAIL_PROTOCOL_FIXTURES','runner_short_circuited_after_fx12_nonpass':False,'fixtures':rows,'claim_boundary':{'same_host_remote_closes_G05_G06':False,'vtpm_closes_G07':False,'energy_unavailable_closes_G13':False}}
 atomic_json(a.output,result); print(json.dumps(result,indent=2)); return 0 if result['status']=='PASS' else 1
if __name__=='__main__': raise SystemExit(main())
