#!/usr/bin/env python3
"""Execute the review-seal round trip and a tamper-negative test in temp storage.

No key or plaintext review artefact enters the release. Passing demonstrates
local byte commitment, authenticated encryption round-trip and tamper rejection.
It does not prove reviewer independence, authorship, key custody or a real blind
review ceremony.
"""
from __future__ import annotations
from pathlib import Path
import base64, hashlib, json, subprocess, sys, tempfile

BASE=Path(__file__).resolve().parents[1]
TOOL=BASE/'TOOLS/review_seal.py'
INPUT=BASE/'REVIEW_SAMPLES/safe_public_review.md'
OUTPUT=BASE/'REVIEW_PROTOCOL/review_seal_selftest.json'

def sha256(path:Path)->str: return hashlib.sha256(path.read_bytes()).hexdigest()
def load(path:Path)->dict: return json.loads(path.read_text(encoding='utf-8'))

def run(cmd:list[str])->subprocess.CompletedProcess[str]:
    return subprocess.run(cmd,capture_output=True,text=True)

def main()->int:
    errors=[]
    with tempfile.TemporaryDirectory(prefix='tap-review-seal-') as raw:
        t=Path(raw); sealed=t/'submission.sealed.json'; receipt=t/'receipt.json'; key=t/'key.hex'
        valid=t/'valid.json'; tampered=t/'tampered.json'; tampered_result=t/'tampered_result.json'; revealed=t/'revealed.md'
        seal=run([sys.executable,str(TOOL),'seal','--input',str(INPUT),'--sealed',str(sealed),'--receipt',str(receipt),'--key-out',str(key),'--submission-id','R2-SELFTEST','--reviewer-id','SYNTHETIC','--round-id','R2-SELFTEST','--reveal-after','2099-01-01T00:00:00Z'])
        verify=run([sys.executable,str(TOOL),'verify','--sealed',str(sealed),'--receipt',str(receipt),'--key',str(key),'--result',str(valid)]) if seal.returncode==0 else None
        reveal=run([sys.executable,str(TOOL),'reveal','--sealed',str(sealed),'--receipt',str(receipt),'--key',str(key),'--output',str(revealed),'--demo-allow-early']) if verify and verify.returncode==0 else None
        if seal.returncode!=0: errors.append(f'seal failed rc={seal.returncode}')
        if verify is None or verify.returncode!=0: errors.append('valid verification failed')
        if reveal is None or reveal.returncode!=0: errors.append('valid reveal failed')
        valid_result=load(valid) if valid.exists() else {}
        byte_equal=revealed.exists() and revealed.read_bytes()==INPUT.read_bytes()
        if not byte_equal: errors.append('revealed bytes differ from original')
        if sealed.exists():
            obj=load(sealed); payload=bytearray(base64.b64decode(obj['ciphertext_b64'])); payload[-1]^=1; obj['ciphertext_b64']=base64.b64encode(bytes(payload)).decode('ascii'); tampered.write_text(json.dumps(obj,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
            bad=run([sys.executable,str(TOOL),'verify','--sealed',str(tampered),'--receipt',str(receipt),'--key',str(key),'--result',str(tampered_result)])
        else:
            bad=None
        bad_result=load(tampered_result) if tampered_result.exists() else {}
        tamper_rejected=bool(bad and bad.returncode!=0 and bad_result.get('status')=='FAIL' and not bad_result.get('decrypt_ok'))
        if not tamper_rejected: errors.append('tampered submission was not rejected')
        key_not_in_package=not any(p.is_file() and (p.suffix=='.hex' or p.name.lower() in {'key','key.txt'}) for p in BASE.rglob('*'))
        if not key_not_in_package: errors.append('key-like release file detected')
    result={
      'version':'0.3','status':'PASS' if not errors else 'FAIL','round_id':'R2-SELFTEST','reviewer_pseudonym':'SYNTHETIC',
      'submission_sha256':sha256(INPUT),'valid_submission':valid_result,'revealed_bytes_equal_original':byte_equal,
      'tampered_submission':bad_result,'tampered_submission_rejected':tamper_rejected,'release_contains_no_key':key_not_in_package,
      'errors':errors,
      'epistemic_limit':'Self-test proves only local authenticated-encryption round-trip, byte commitment and tamper rejection; it does not establish reviewer independence, authorship, key custody, deadline integrity or absence of off-protocol coordination.'
    }
    OUTPUT.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(result,ensure_ascii=False,indent=2)); return 0 if not errors else 1
if __name__=='__main__': raise SystemExit(main())
