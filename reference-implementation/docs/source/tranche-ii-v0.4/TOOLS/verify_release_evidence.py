#!/usr/bin/env python3
from pathlib import Path
import hashlib,json,os,platform
BASE=Path(__file__).resolve().parents[1]; OUT=BASE/'ASSURANCE/release_evidence_verification.json'
def sha(p):
    h=hashlib.sha256(); h.update(p.read_bytes()); return h.hexdigest()
def current_env():
    cpu='unknown'
    try:
        for line in Path('/proc/cpuinfo').read_text(errors='ignore').splitlines():
            if line.lower().startswith('model name'): cpu=line.split(':',1)[1].strip(); break
    except Exception: pass
    return {'platform':platform.platform(),'machine':platform.machine(),'python':platform.python_version(),'cpu_model':cpu,'logical_cpu_count':os.cpu_count()}
def main():
    d=json.loads((BASE/'RELEASE_EVIDENCE.json').read_text()); errors=[]; checked=0
    for group in ['checker_sources','inputs','results']:
        for r in d[group]:
            p=BASE/r['path']; checked+=1
            if not p.is_file(): errors.append(f"missing {r['path']}")
            elif sha(p)!=r['sha256']: errors.append(f"hash mismatch {r['path']}")
    e=current_env(); esha=hashlib.sha256(json.dumps(e,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    if esha!=d['environment']['sha256']: errors.append('environment fingerprint mismatch')
    result={'version':'0.4','status':'PASS' if not errors else 'FAIL','checked_hashes':checked,'environment_sha256':esha,'errors':errors,'fixture':'FX-84','claim_limit':'Byte and environment binding only; no semantic or cryptographic identity attestation.'}
    OUT.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n'); print(json.dumps(result,ensure_ascii=False,indent=2)); return 0 if not errors else 1
if __name__=='__main__': raise SystemExit(main())
