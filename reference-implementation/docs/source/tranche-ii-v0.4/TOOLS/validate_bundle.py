#!/usr/bin/env python3
from __future__ import annotations
from pathlib import Path
import csv,hashlib,json,os,py_compile,re,subprocess,sys,yaml
BASE=Path(__file__).resolve().parents[1]; REG=BASE/'REGISTRY'
def y(name): return yaml.safe_load((REG/name).read_text(encoding='utf-8'))
def j(path): return json.loads((BASE/path).read_text(encoding='utf-8'))
def unique(rows,key,label,errors):
    vals=[x[key] for x in rows]
    if len(vals)!=len(set(vals)): errors.append(f'duplicate {label} IDs')
    return set(vals)
def main():
    errors=[]; warnings=[]
    if os.environ.get('SKIP_REFERENCE_RERUN')!='1':
        r=subprocess.run([sys.executable,str(BASE/'TOOLS/run_reference_checks.py')],cwd=BASE,capture_output=True,text=True)
        if r.returncode: errors.append('reference runner failed: '+(r.stderr or r.stdout)[-1500:])
    # Parse all machine files.
    for p in list(REG.glob('*.yaml'))+list((BASE/'SCHEMAS').glob('*.json')):
        try: yaml.safe_load(p.read_text()) if p.suffix=='.yaml' else json.loads(p.read_text())
        except Exception as e: errors.append(f'parse failed {p.relative_to(BASE)}: {e}')
    threats=y('threats.yaml')['threats']; props=y('assurance_properties.yaml')['properties']; fixtures=y('fixture_candidates.yaml')['fixtures']; hard=y('hard_invariants.yaml')['invariants']; mapping=y('threat_implementation_map.yaml')['rows']; controls=y('controls.yaml')['controls']; kernels=y('trusted_components.yaml')['components']; gates=y('normative_readiness_gates.yaml')['gates']; review=y('review_findings.yaml'); deps=y('review_dependency_profiles.yaml')['profiles']
    tids=unique(threats,'id','threat',errors); pids=unique(props,'id','property',errors); fids=unique(fixtures,'id','fixture',errors); hids=unique(hard,'id','hard invariant',errors); cids=unique(controls,'id','control',errors); kids=unique(kernels,'id','kernel',errors); gids=unique(gates,'id','gate',errors)
    if len(threats)!=80: errors.append(f'threat count {len(threats)} != 80')
    if len(fixtures)!=88: errors.append(f'fixture count {len(fixtures)} != 88')
    if len(hard)!=33: errors.append(f'hard invariant count {len(hard)} != 33')
    if len(kernels)!=9: errors.append(f'kernel count {len(kernels)} != 9')
    m={x['threat_id']:x for x in mapping}
    if set(m)!=tids: errors.append('implementation map not total')
    for r in mapping:
        for x in r.get('required_control_ids',[]):
            if x not in cids: errors.append(f"{r['threat_id']}: unknown control {x}")
        for x in r.get('trusted_kernel_dependencies',[]):
            if x not in kids: errors.append(f"{r['threat_id']}: unknown kernel {x}")
        for x in r.get('hard_invariant_ids',[]):
            if x not in hids: errors.append(f"{r['threat_id']}: unknown invariant {x}")
        for x in r.get('fixture_ids',[]):
            if x not in fids: errors.append(f"{r['threat_id']}: unknown fixture {x}")
        if r.get('release_gate') not in gids: errors.append(f"{r['threat_id']}: unknown gate")
    for inv in hard:
        if not inv.get('negative_fixtures'): errors.append(f"{inv['id']}: no negative fixture")
        for x in inv.get('negative_fixtures',[]):
            if x not in fids: errors.append(f"{inv['id']}: unknown fixture {x}")
        for x in inv.get('property_refs',[]):
            if x not in pids: errors.append(f"{inv['id']}: unknown property {x}")
    prose=(BASE/'11_SECURITY_OBJECTIVES_AND_ASSURANCE_PROPERTIES.md').read_text()
    for hid in hids:
        if len(re.findall(rf'^{re.escape(hid)}\b',prose,re.M))!=1: errors.append(f'{hid}: prose occurrence != 1')
    # Current result artefacts.
    result_paths=['REFERENCE_CHECKS.json','ASSURANCE/trusted_kernel_results.json','ASSURANCE/threat_implementation_map_results.json','CALIBRATION/node_calibration_node_results.json','CALIBRATION/calibration_transfer_results.json','ASSURANCE/zone0_emergency_results.json','ASSURANCE/provider_residual_state_results.json','ASSURANCE/reviewer_dependency_results.json','ASSURANCE/witness_external_audit_results.json','ASSURANCE/release_evidence_verification.json']
    statuses={}
    for p in result_paths:
        if not (BASE/p).exists(): errors.append(f'missing {p}'); continue
        d=j(p); statuses[p]=d.get('status')
        if d.get('status')!='PASS': errors.append(f"{p}: expected PASS, got {d.get('status')}")
    tlc=j('FORMAL/tlc_gate_result.json') if (BASE/'FORMAL/tlc_gate_result.json').exists() else {'status':'MISSING','gate_passed':False}
    if tlc.get('status') not in {'PASS','BLOCKED_MISSING_TOOL_BINARY','BLOCKED_CHECKSUM_MISMATCH','BLOCKED_JAVA_MISSING','FAIL'}: errors.append(f"unexpected TLC status {tlc.get('status')}")
    # Review R3 source hash.
    for src in review.get('sources',[]):
        p=BASE/src['source_file']
        if not p.exists(): errors.append(f"missing review source {src['source_file']}")
        else:
            h=hashlib.sha256(p.read_bytes()).hexdigest()
            if h!=src['sha256']: errors.append(f"review source hash mismatch {src['source_file']}")
    if not any(x['id']=='RDP-DEEPSEEK-R3' for x in deps): errors.append('missing R3 dependency profile')
    # Docs and scripts.
    for n in range(10,25):
        if not list(BASE.glob(f'{n:02d}_*.md')): errors.append(f'missing document {n}')
    for p in BASE.glob('TOOLS/*.py'):
        try: py_compile.compile(str(p),doraise=True)
        except Exception as e: errors.append(f'compile failed {p.name}: {e}')
    # Release evidence must verify.
    if not (BASE/'RELEASE_EVIDENCE.json').exists(): errors.append('missing RELEASE_EVIDENCE.json')
    # Normative readiness blockers.
    blocked=[]
    if not tlc.get('gate_passed'): blocked.append('GATE-NR-TLC')
    blocked.append('GATE-NR-HUMAN-REVIEW')
    blocked.append('GATE-NR-ANCHOR')
    node=j('CALIBRATION/node_calibration_record.json') if (BASE/'CALIBRATION/node_calibration_record.json').exists() else {}
    if node.get('status')!='NODE_CALIBRATED': blocked.append('GATE-NR-CALIBRATION-DIRECT-ENERGY')
    # A3/A4 external audit is not actually performed by synthetic case.
    blocked.append('GATE-NR-A3A4-EXTERNAL-AUDIT')
    status='PASS' if not errors else 'FAIL'; readiness='NOT_PASSED' if blocked or errors else 'PASSED'
    result={'version':'0.4','status':status,'normative_readiness':readiness,'project_status':'PRE_NORMATIVE_NOT_PRODUCTION_READY','threat_count':len(threats),'P0':sum(x['priority']=='P0' for x in threats),'P1':sum(x['priority']=='P1' for x in threats),'property_count':len(props),'hard_invariant_count':len(hard),'fixture_count':len(fixtures),'control_count':len(controls),'trusted_kernel_count':len(kernels),'implementation_map_count':len(mapping),'review_finding_count':len(review['findings']),'review_source_count':len(review.get('sources',[])),'tlc_status':tlc.get('status'),'tlc_gate_passed':tlc.get('gate_passed',False),'node_calibration_status':node.get('status'),'blocked_gates':sorted(set(blocked)),'synthetic_and_node_checks':statuses,'errors':errors,'warnings':warnings,'assurance_limits':['No production safety claim.','No direct-Joule claim when sensor absent.','No provider-side physical deletion claim.','No independent human review gate passed.','No signed or externally timestamped release root.','TLC remains blocked unless gate_passed is true.']}
    (BASE/'QA_REPORT.json').write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    md=f"""# QA Report — Tranche II v0.4\n\n## Result\n\n```text\nSTRUCTURAL / REFERENCE QA: {status}\nNORMATIVE READINESS: {readiness}\nPROJECT STATUS: PRE-NORMATIVE / NOT PRODUCTION READY\nTLC: {tlc.get('status')}\nNODE CALIBRATION: {node.get('status')}\n```\n\n## Counts\n\n| Object | Count |\n|---|---:|\n| Threat cards | {len(threats)} |\n| P0 / P1 | {sum(x['priority']=='P0' for x in threats)} / {sum(x['priority']=='P1' for x in threats)} |\n| Assurance properties | {len(props)} |\n| Hard invariants | {len(hard)} |\n| Fixtures | {len(fixtures)} |\n| Controls | {len(controls)} |\n| Trusted-kernel components | {len(kernels)} |\n| Implementation-map rows | {len(mapping)} |\n\n## Blocked normative gates\n\n"""+''.join(f'- `{x}`\n' for x in sorted(set(blocked)))+"""\n## Evidence limits\n\n- Reference checks are synthetic or partial owned-node evidence.\n- Direct energy remains unknown when no calibrated Joule sensor is exposed.\n- Machine-readable independence declarations are not external audits.\n- Provider residual classification does not prove physical deletion.\n- Release evidence binds bytes and environment description, not semantic truth.\n- Manifest and release root remain untrusted until signed or externally anchored.\n"""
    if errors: md+='\n## Errors\n\n'+''.join(f'- {x}\n' for x in errors)
    (BASE/'QA_REPORT.md').write_text(md,encoding='utf-8')
    print(json.dumps(result,ensure_ascii=False,indent=2)); return 0 if not errors else 1
if __name__=='__main__': raise SystemExit(main())
