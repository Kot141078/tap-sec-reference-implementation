#!/usr/bin/env python3
from __future__ import annotations
from pathlib import Path
from datetime import datetime,timezone
import hashlib,json,os,platform,subprocess
BASE=Path(__file__).resolve().parents[1]; FORMAL=BASE/'FORMAL'; OUT=FORMAL/'tlc_gate_result.json'
def sha(p):
    h=hashlib.sha256(); h.update(p.read_bytes()); return h.hexdigest()
def main():
    jar=Path(os.environ.get('TLA2TOOLS_JAR',str(FORMAL/'tla2tools-v1.7.4.jar')))
    run=subprocess.run([str(FORMAL/'run_tlc_fx13.sh'),str(jar)],cwd=FORMAL,capture_output=True,text=True)
    rr=json.loads((FORMAL/'tlc_run_results.json').read_text()) if (FORMAL/'tlc_run_results.json').exists() else {'status':'UNKNOWN'}
    inputs={x.name:sha(x) for x in [FORMAL/'FX13_FamiliarReplay.tla',FORMAL/'FX13_Safe.cfg',FORMAL/'FX13_Unsafe.cfg']}
    gate_passed=rr.get('status')=='PASS'
    result={'version':'0.4','status':'PASS' if gate_passed else rr.get('status','BLOCKED_OR_FAILED'),'gate_passed':gate_passed,'executed_at':datetime.now(timezone.utc).isoformat(),'tool':{'release':'v1.7.4','expected_sha1':'bee4a54f3ee3d4afc347c3240ec2d9e93b075104','jar_present':jar.is_file()},'inputs_sha256':inputs,'runner_return_code':run.returncode,'runner_stdout_tail':run.stdout[-1000:],'runner_stderr_tail':run.stderr[-1000:],'claim':'TLC_EXECUTED_FOR_FX13' if gate_passed else 'TLC_NOT_EXECUTED_OR_GATE_NOT_PASSED','fixture':'FX-87','limitations':['Python bounded explorer is separate E2 evidence and does not satisfy this gate.']}
    OUT.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n');
    attempt={'version':'0.4','status':result['status'],'attempted_at':result['executed_at'],'environment':{'java_available':subprocess.run(['bash','-lc','command -v java >/dev/null'],capture_output=True).returncode==0,'java_version':subprocess.run(['java','-version'],capture_output=True,text=True).stderr.splitlines()[0] if subprocess.run(['bash','-lc','command -v java >/dev/null'],capture_output=True).returncode==0 else None,'platform':platform.platform(),'tla2tools_jar_present':jar.is_file()},'pinned_tool':result['tool'],'specification':inputs,'provided_runner':'FORMAL/run_tlc_fx13.sh','claim':result['claim'],'next_acceptance_condition':'Current pinned-tool SAFE PASS plus expected UNSAFE counterexample with retained logs.'}
    (FORMAL/'tlc_execution_attempt.json').write_text(json.dumps(attempt,ensure_ascii=False,indent=2)+'\n')
    print(json.dumps(result,ensure_ascii=False,indent=2)); return 0
if __name__=='__main__': raise SystemExit(main())
