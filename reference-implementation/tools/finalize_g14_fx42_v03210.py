#!/usr/bin/env python3
from __future__ import annotations

import sys
sys.dont_write_bytecode = True
import argparse
from pathlib import Path
from g14_common_v03210 import *
def main():
 ap=argparse.ArgumentParser(); ap.add_argument('--fixture-aggregate',type=Path,required=True); ap.add_argument('--fixture-ref',type=Path,required=True); ap.add_argument('--clean-validation',type=Path,required=True); a=ap.parse_args(); d=load_json(a.fixture_aggregate); c=load_json(a.clean_validation)
 if c.get('status')!='PASS': raise SystemExit('clean validation nonpass')
 ref={'schema_version':1,'fixture_id':'M4-FX-42','status':'PASS','source_kind':'FRESH_G14_CLEAN_EXTRACTION','source_evidence_class':'E2_SYNTHETIC_EXECUTION','source_artifact_sha256':sha256_file(a.clean_validation),'public_payload_included':True,'raw_source_path_disclosed':False,'preliminary':False}
 atomic_json(a.fixture_ref,ref)
 for r in d['fixtures']:
  if r['id']=='M4-FX-42': r.update({'status':'PASS','executed':True,'evidence_class':'E2_SYNTHETIC_EXECUTION','reason':None,'evidence':[{'path':'evidence/public/fixture_refs/M4-FX-42.json','sha256':sha256_file(a.fixture_ref)}]})
 d['preliminary_fx42']=False
 counts={k:sum(1 for r in d['fixtures'] if r['status']==k) for k in ('PASS','PASS_FAIL_CLOSED','BLOCKED','FAIL')}; d['summary']={'total':len(d['fixtures']),'pass':counts['PASS'],'pass_fail_closed':counts['PASS_FAIL_CLOSED'],'blocked':counts['BLOCKED'],'fail':counts['FAIL']}
 if d['summary']!={'total':42,'pass':16,'pass_fail_closed':24,'blocked':2,'fail':0}: raise SystemExit('final summary mismatch')
 atomic_json(a.fixture_aggregate,d); return 0
if __name__=='__main__': raise SystemExit(main())
