import json,subprocess,sys
from pathlib import Path

def test_g14_fixture_map_exact(repo_root:Path):
 d=json.loads((repo_root/'registry/G14_FIXTURE_EVIDENCE_MAP_v0_3_2_10.json').read_text())
 assert len(d['fixtures'])==42
 assert d['expected_summary']=={'total':42,'pass':16,'pass_fail_closed':24,'blocked':2,'fail':0}
 assert set(d['external_blocked'])=={'M4-FX-14','M4-FX-38'}
 assert d['fixtures']['M4-FX-32']['expected_status']=='PASS_FAIL_CLOSED'
 assert 'M4-FX-32' in d['pass_fail_closed']

def test_g14_local_aggregate_includes_formal_and_release(repo_root:Path):
 import yaml
 d=yaml.safe_load((repo_root/'registry/m4_acceptance_gates.yaml').read_text())
 local=set(d['aggregate_verdicts']['M4_LOCAL_HOST_BOUNDARY_PASS'])
 assert {'M4-G12','M4-G14'}<=local
 assert d['aggregate_verdicts']['M4_PARTIAL_PASS_WITH_BLOCKED_GATES']['allowed_blocked_external']==['M4-G05','M4-G06','M4-G07','M4-G13']

def test_g14_protected_runtime_manifest_current(repo_root:Path):
 import hashlib
 d=json.loads((repo_root/'registry/G14_PROTECTED_RUNTIME_SURFACES_v0_3_2_10.json').read_text())
 for row in d['files']:
  p=repo_root/row['path']; assert p.is_file(); assert hashlib.sha256(p.read_bytes()).hexdigest()==row['sha256']

def test_g14_tools_compile(repo_root:Path):
 tools=['g14_common_v03210.py','g14_fx12_v03211.py','validate_fx12_dual_swtpm_v03211.py','g14_fx12_v03212.py','validate_fx12_dual_swtpm_v03212.py','validate_g14_accepted_evidence_v03210.py','run_g14_protocol_fixtures_v03210.py','run_g14_static_fixtures_v03210.py','build_g14_fixture_aggregate_v03210.py','build_g14_public_release_v03210.py','validate_g14_release_v03210.py','public_safety_scan_v03210.py','finalize_g14_fx42_v03210.py','project_g14_accepted_evidence_public_v03213.py','validate_g14_public_evidence_projection_v03213.py','validate_g14_public_evidence_projection_v03213.py']
 r=subprocess.run([sys.executable,'-m','py_compile',*[str(repo_root/'tools'/x) for x in tools]],capture_output=True,text=True)
 assert r.returncode==0,r.stdout+r.stderr
