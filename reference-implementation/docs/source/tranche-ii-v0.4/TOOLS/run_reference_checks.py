#!/usr/bin/env python3
"""Execute bundled no-network reference checks. Formal blockers remain semantic blockers, not fabricated PASS results."""
from __future__ import annotations
from pathlib import Path
from datetime import datetime,timezone
import hashlib,json,subprocess,sys
BASE=Path(__file__).resolve().parents[1]; OUT=BASE/'REFERENCE_CHECKS.json'
CHECKS=[
 ('metabolic_calibration',BASE/'TOOLS/calibrate_metabolic_cost.py',BASE/'CALIBRATION/metabolic_calibration_results.json'),
 ('reality_debt',BASE/'TOOLS/evaluate_reality_debt.py',BASE/'CALIBRATION/reality_debt_results.json'),
 ('witness_independence',BASE/'TOOLS/verify_failure_domains.py',BASE/'ASSURANCE/witness_independence_results.json'),
 ('governance',BASE/'TOOLS/check_governance_assurance.py',BASE/'ASSURANCE/governance_assurance_results.json'),
 ('shadow_termination',BASE/'TOOLS/check_shadow_termination.py',BASE/'ASSURANCE/shadow_branch_termination_results.json'),
 ('review_seal',BASE/'TOOLS/selftest_review_seal.py',BASE/'REVIEW_PROTOCOL/review_seal_selftest.json'),
 ('review_disclosure',BASE/'TOOLS/selftest_review_disclosure.py',BASE/'REVIEW_SAMPLES/disclosure_test_results.json'),
 ('fx13_reference_explorer',BASE/'FORMAL/fx13_state_explorer.py',BASE/'FORMAL/fx13_state_explorer_results.json'),
 ('trusted_kernel',BASE/'TOOLS/check_trusted_kernel.py',BASE/'ASSURANCE/trusted_kernel_results.json'),
 ('threat_implementation_map',BASE/'TOOLS/check_threat_implementation_map.py',BASE/'ASSURANCE/threat_implementation_map_results.json'),
 ('node_calibration',BASE/'TOOLS/run_node_calibration.py',BASE/'CALIBRATION/node_calibration_node_results.json'),
 ('calibration_transfer',BASE/'TOOLS/check_calibration_transfer.py',BASE/'CALIBRATION/calibration_transfer_results.json'),
 ('zone0_emergency',BASE/'TOOLS/check_zone0_emergency.py',BASE/'ASSURANCE/zone0_emergency_results.json'),
 ('provider_residual',BASE/'TOOLS/check_provider_residual.py',BASE/'ASSURANCE/provider_residual_state_results.json'),
 ('reviewer_dependencies',BASE/'TOOLS/check_reviewer_dependencies.py',BASE/'ASSURANCE/reviewer_dependency_results.json'),
 ('witness_external_audit',BASE/'TOOLS/check_witness_external_audit.py',BASE/'ASSURANCE/witness_external_audit_results.json'),
 ('tlc_gate_attempt',BASE/'TOOLS/attempt_tlc_gate.py',BASE/'FORMAL/tlc_gate_result.json'),
]
def sha(p):
    h=hashlib.sha256(); h.update(p.read_bytes()); return h.hexdigest()
def main():
    rows=[]; errors=[]
    for name,script,result_path in CHECKS:
        run=subprocess.run([sys.executable,str(script)],cwd=BASE,capture_output=True,text=True)
        semantic=None
        if result_path.exists():
            try: semantic=json.loads(result_path.read_text()).get('status')
            except Exception: semantic='INVALID_JSON'
        row={'name':name,'script':script.relative_to(BASE).as_posix(),'script_sha256':sha(script),'return_code':run.returncode,'execution_status':'PASS' if run.returncode==0 else 'FAIL','semantic_status':semantic,'result':result_path.relative_to(BASE).as_posix(),'result_sha256':sha(result_path) if result_path.exists() else None,'stderr_tail':run.stderr[-800:] if run.stderr else ''}
        rows.append(row)
        if run.returncode!=0: errors.append(f'{name} failed rc={run.returncode}')
    result={'version':'0.4','status':'PASS' if not errors else 'FAIL','executed_at':datetime.now(timezone.utc).isoformat(),'checks':rows,'errors':errors,'evidence_class':'E2_SYNTHETIC_AND_PARTIAL_NODE_EXECUTION','limitations':['No real credentials, third-party targets or external propagation.','TLC semantic status may remain BLOCKED and therefore blocks normative readiness even when this runner itself completes.','Node calibration is not deployment approval.']}
    OUT.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n'); print(json.dumps(result,ensure_ascii=False,indent=2)); return 0 if not errors else 1
if __name__=='__main__': raise SystemExit(main())
