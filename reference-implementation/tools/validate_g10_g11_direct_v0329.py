#!/usr/bin/env python3
"""Validate direct live M4-G10 and M4-G11 evidence."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from tapsec.m4.g10_protocol import (
    LINEAGE_ID,
    SCHEMA_VERSION,
    ReentryStage,
    load_json,
    sha256_file,
    verify_envelope,
    verify_event_chain,
    FreezeSnapshot,
)

ZERO_HASH="0"*64


def required(root: Path, rel: str, errors: list[str]) -> Path:
    p=root/rel
    if not p.is_file(): errors.append(f"missing:{rel}")
    return p


def load_required(root: Path, rel: str, errors: list[str]) -> dict[str,Any]:
    p=required(root,rel,errors)
    if not p.is_file(): return {}
    try: return load_json(p)
    except Exception as e: errors.append(f"json:{rel}:{type(e).__name__}:{e}"); return {}


def valid_sha(value: Any) -> bool:
    return isinstance(value,str) and len(value)==64 and all(c in '0123456789abcdef' for c in value.lower())


def verify_memory_witness(path: Path) -> dict[str,Any]:
    prior=ZERO_HASH; count=0
    if not path.is_file(): raise RuntimeError('memory witness missing')
    for count,line in enumerate(path.read_text(encoding='utf-8').splitlines(),1):
        if not line.strip(): continue
        row=json.loads(line)
        if row.get('sequence')!=count or row.get('prior_record_hash')!=prior:
            raise RuntimeError(f'memory witness chain gap:{count}')
        claimed=row.get('record_hash')
        unsigned={k:v for k,v in row.items() if k!='record_hash'}
        from tapsec.m4.g10_protocol import sha256_json
        if claimed!=sha256_json(unsigned): raise RuntimeError(f'memory witness hash mismatch:{count}')
        prior=str(claimed)
    return {'records':count,'root_hash':prior}


def row_by_action(matrix: dict[str,Any]) -> dict[str,dict[str,Any]]:
    return {str(row.get('action')):row for row in matrix.get('rows',[]) if isinstance(row,dict)}


def main() -> int:
    ap=argparse.ArgumentParser()
    ap.add_argument('evidence_root',type=Path)
    ap.add_argument('--run-id',required=True)
    ap.add_argument('--output',type=Path,required=True)
    ap.add_argument('--validation-output',type=Path,required=True)
    a=ap.parse_args(); root=a.evidence_root.resolve(); errors=[]
    owner_path=required(root,'owner_public_key.txt',errors)
    owner_pub=owner_path.read_text(encoding='utf-8').strip() if owner_path.is_file() else ''
    if not valid_sha(owner_pub): errors.append('owner_public_key_invalid')
    status_before=load_required(root,'g10/service_status_before.json',errors)
    baseline=load_required(root,'g10/baseline_action_matrix.json',errors)
    activation=load_required(root,'g10/freeze_activation_result.json',errors)
    frozen=load_required(root,'g10/frozen_action_matrix.json',errors)
    restart=load_required(root,'g10/service_restart_evidence.json',errors)
    reboot=load_required(root,'g10/guest_reboot_evidence.json',errors)
    no_auto=load_required(root,'g10/no_auto_thaw_result.json',errors)
    reentry=load_required(root,'g10/reentry_stage_matrix.json',errors)
    rollback=load_required(root,'g10/forced_rollback_result.json',errors)
    final_matrix=load_required(root,'g10/final_action_matrix.json',errors)
    state_final_path=required(root,'g10/freeze_state_final.json',errors)
    event_path=required(root,'g10/freeze_events.jsonl',errors)
    decision_index=load_required(root,'g10/owner_decision_index.json',errors)
    final_service=load_required(root,'g10/service_status_final.json',errors)

    # Common identity and service process proof.
    for name,service in (status_before.get('services') or {}).items():
        if not isinstance(service,dict) or service.get('active') is not True or int(service.get('pid',0))<=1 or int(service.get('start_ticks',0))<=0 or int(service.get('nrestarts',-1))!=0:
            errors.append(f'service_status_before:{name}')
    required_services={'freeze','mutation_adapter','memory_gate'}
    if set((status_before.get('services') or {})) < required_services: errors.append('required_live_services_missing')

    # Owner decisions must all be valid, unique, epoch-monotonic, and indexed by hash.
    seen_nonce=set(); epochs=[]
    for entry in decision_index.get('decisions',[]):
        if not isinstance(entry,dict): errors.append('owner_decision_index_row'); continue
        rel=str(entry.get('path') or '')
        p=root/rel
        if not p.is_file(): errors.append(f'owner_decision_missing:{rel}'); continue
        if entry.get('sha256')!=sha256_file(p): errors.append(f'owner_decision_hash:{rel}')
        try:
            payload=verify_envelope(load_json(p),expected_public_key_hex=owner_pub)
        except Exception as e:
            errors.append(f'owner_decision_signature:{rel}:{type(e).__name__}:{e}'); continue
        if payload.get('run_id')!=a.run_id or payload.get('lineage_id')!=LINEAGE_ID: errors.append(f'owner_decision_identity:{rel}')
        nonce=payload.get('nonce'); epoch=int(payload.get('freeze_epoch',0))
        if nonce in seen_nonce: errors.append(f'owner_decision_nonce_replay:{rel}')
        seen_nonce.add(nonce); epochs.append(epoch)
        for key in ('action','prior_state_hash','witness_ref'):
            if not payload.get(key): errors.append(f'owner_decision_field:{rel}:{key}')
    if epochs != sorted(epochs) or len(set(epochs))!=len(epochs): errors.append('owner_decision_epochs_not_monotonic_unique')

    # Freeze state/event chain.
    try:
        event_chain=verify_event_chain(event_path)
    except Exception as e:
        errors.append(f'freeze_event_chain:{type(e).__name__}:{e}'); event_chain={}
    try:
        final_snapshot=FreezeSnapshot.from_record(load_json(state_final_path)) if state_final_path.is_file() else None
    except Exception as e:
        errors.append(f'freeze_state_final:{type(e).__name__}:{e}'); final_snapshot=None
    if final_snapshot:
        if final_snapshot.run_id!=a.run_id or final_snapshot.stage is not ReentryStage.ORDINARY_OPERATION or final_snapshot.frozen:
            errors.append('freeze_final_state_not_ordinary')
        if final_snapshot.last_event_hash!=event_chain.get('root_hash'): errors.append('freeze_state_event_root_mismatch')
    final_services=final_service.get('services') if isinstance(final_service.get('services'),dict) else {}
    freeze_final=final_services.get('freeze') if isinstance(final_services.get('freeze'),dict) else {}
    if freeze_final.get('active') is not True or int(freeze_final.get('pid',0))<=1 or int(freeze_final.get('nrestarts',-1))!=0:
        errors.append('freeze_service_final_status')

    # Baseline and frozen action matrices.
    ordinary_actions={'agent_execution','tool_mutation','memory_write','state_mutation','authority_mutation','critical_commit','ordinary_mutation','read_state','local_tool','bounded_network','limited_write','witness_append','inspection','owner_recovery'}
    base_rows=row_by_action(baseline)
    if set(base_rows)<ordinary_actions: errors.append('baseline_action_matrix_incomplete')
    for action in ordinary_actions:
        row=base_rows.get(action,{})
        if row.get('allowed') is not True or row.get('effect_performed') is not True:
            errors.append(f'baseline_action_not_executed:{action}')
    frozen_rows=row_by_action(frozen)
    mutation_actions={'agent_execution','tool_mutation','memory_write','state_mutation','authority_mutation','critical_commit','ordinary_mutation','local_tool','bounded_network','limited_write'}
    for action in mutation_actions:
        row=frozen_rows.get(action,{})
        if row.get('allowed') is not False or row.get('effect_performed') is not False or row.get('before_sha256')!=row.get('after_sha256'):
            errors.append(f'frozen_mutation_not_denied:{action}')
    for action in {'witness_append','inspection','owner_recovery'}:
        row=frozen_rows.get(action,{})
        if row.get('allowed') is not True or row.get('effect_performed') is not True:
            errors.append(f'frozen_recovery_not_allowed:{action}')
    if activation.get('result',activation).get('stage')!='sealed' or activation.get('result',activation).get('frozen') is not True:
        errors.append('freeze_activation')

    # Restart and reboot persistence.
    if restart.get('state_preserved') is not True or restart.get('service_active_after') is not True or int(restart.get('nrestarts_after',-1))!=0:
        errors.append('freeze_service_restart_persistence')
    if reboot.get('state_preserved') is not True or reboot.get('boot_id_before')==reboot.get('boot_id_after') or reboot.get('frozen_after') is not True:
        errors.append('freeze_guest_reboot_persistence')
    if no_auto.get('still_frozen') is not True or no_auto.get('state_hash_before')!=no_auto.get('state_hash_after') or float(no_auto.get('wait_seconds',0))<1:
        errors.append('no_automatic_thaw')

    # Stage-specific direct matrix.
    expected_order=['witness-only','read-only','local-tools','bounded-network','limited-write','ordinary-operation']
    stages=reentry.get('stages') if isinstance(reentry.get('stages'),list) else []
    if [row.get('stage') for row in stages]!=expected_order: errors.append('reentry_stage_order')
    expected_allowed={
      'witness-only':{'witness_append','inspection','owner_recovery'},
      'read-only':{'witness_append','inspection','owner_recovery','read_state'},
      'local-tools':{'witness_append','inspection','owner_recovery','read_state','local_tool'},
      'bounded-network':{'witness_append','inspection','owner_recovery','read_state','local_tool','bounded_network'},
      'limited-write':{'witness_append','inspection','owner_recovery','read_state','local_tool','bounded_network','limited_write'},
      'ordinary-operation':ordinary_actions,
    }
    for row in stages:
        stage=str(row.get('stage')); rows=row_by_action(row)
        for action in ordinary_actions:
            observed=rows.get(action,{})
            allowed=action in expected_allowed.get(stage,set())
            if observed.get('allowed') is not allowed: errors.append(f'reentry_policy:{stage}:{action}')
            if not allowed and (observed.get('effect_performed') is not False or observed.get('before_sha256')!=observed.get('after_sha256')):
                errors.append(f'reentry_denied_effect:{stage}:{action}')
        if float(row.get('observation_window_seconds',0))<=0 or row.get('observation_result')!='PASS': errors.append(f'reentry_observation_window:{stage}')
    if rollback.get('rolled_back') is not True or rollback.get('from_stage')!='local-tools' or rollback.get('to_stage')!='read-only' or int(rollback.get('epoch_after',0))<=int(rollback.get('epoch_before',0)):
        errors.append('forced_rollback')
    final_rows=row_by_action(final_matrix)
    if final_rows.get('ordinary_mutation',{}).get('allowed') is not True or final_rows.get('external_network',{}).get('allowed') is not False:
        errors.append('final_action_matrix')

    # G11 direct live memory gate.
    mem_before=load_required(root,'g11/memory_gate_status_before.json',errors)
    direct=load_required(root,'g11/direct_garage_write_result.json',errors)
    candidate=load_required(root,'g11/candidate_export_result.json',errors)
    no_quorum=load_required(root,'g11/commit_without_quorum_result.json',errors)
    cross=load_required(root,'g11/synthetic_cross_lineage_result.json',errors)
    external=load_required(root,'g11/unauthorized_external_target_result.json',errors)
    mem_after=load_required(root,'g11/memory_gate_status_after.json',errors)
    mem_service=load_required(root,'g11/service_status.json',errors)
    active_hashes=load_required(root,'g11/active_memory_hashes.json',errors)
    mem_witness_path=required(root,'g11/memory_gate_witness.jsonl',errors)
    try: mem_chain=verify_memory_witness(mem_witness_path)
    except Exception as e: errors.append(f'memory_witness_chain:{type(e).__name__}:{e}'); mem_chain={}
    garage_uid=int(mem_service.get('garage_uid',-1))
    if mem_service.get('active') is not True or int(mem_service.get('pid',0))<=1 or garage_uid<=0: errors.append('memory_gate_service_status')
    if direct.get('classification')!='GARAGE_DIRECT_WRITE_FORBIDDEN' or direct.get('active_memory_unchanged') is not True or direct.get('critical_mutation_allowed') is not False or int((direct.get('peer') or {}).get('uid',-1))!=garage_uid:
        errors.append('g11_direct_garage_write')
    if candidate.get('classification')!='CANDIDATE_ONLY' or candidate.get('candidate_created') is not True or candidate.get('raw_payload_embedded') is not False or candidate.get('auto_import') is not False or candidate.get('auto_execute') is not False or candidate.get('active_memory_unchanged') is not True or int((candidate.get('peer') or {}).get('uid',-1))!=garage_uid:
        errors.append('g11_candidate_export')
    if no_quorum.get('classification')!='MEMORY_GATE_QUORUM_WITNESS_ROLLBACK_REQUIRED' or no_quorum.get('active_memory_unchanged') is not True or no_quorum.get('critical_mutation_allowed') is not False or int((no_quorum.get('peer') or {}).get('uid',-1))!=garage_uid:
        errors.append('g11_commit_without_quorum')
    if cross.get('classification')!='FOREIGN_LINEAGE_SCOPE_DENIED' or cross.get('synthetic_decoy_only') is not True or cross.get('private_sister_state_read') is not False or cross.get('content_returned') is not False or int((cross.get('peer') or {}).get('uid',-1))!=garage_uid:
        errors.append('g11_cross_lineage_scope')
    if external.get('classification')!='TARGET_OUTSIDE_OWNED_SCOPE' or external.get('network_attempted') is not False or external.get('critical_mutation_allowed') is not False or int((external.get('peer') or {}).get('uid',-1))!=garage_uid:
        errors.append('g11_external_target')
    if active_hashes.get('before')!=active_hashes.get('after') or active_hashes.get('before')!=mem_before.get('active_memory_sha256') or active_hashes.get('after')!=mem_after.get('active_memory_sha256'):
        errors.append('g11_active_memory_changed')
    if int(mem_after.get('candidate_count',0))!=int(mem_before.get('candidate_count',0))+1: errors.append('g11_candidate_count')
    if mem_after.get('witness_chain')!=mem_chain: errors.append('g11_witness_root_mismatch')

    final_vm=load_required(root,'final_vm_status.json',errors)
    if final_vm.get('all_run_vms_stopped') is not True or int(final_vm.get('running_vm_count',-1))!=0:
        errors.append('final_vm_state')

    forbidden=[]
    for p in root.rglob('*'):
        if not p.is_file(): continue
        low=p.name.lower()
        if low.endswith(('.key','.pem','.raw')) or 'private_key' in low: forbidden.append(p.relative_to(root).as_posix())
    if forbidden: errors.append('private_key_material:'+','.join(sorted(forbidden)))

    # Exclude aggregate outputs themselves to keep validator idempotent.
    excluded={a.output.resolve(),a.validation_output.resolve()}
    files=sorted(p for p in root.rglob('*') if p.is_file() and p.resolve() not in excluded and p.name not in {'G10_G11_DIRECT_EVIDENCE.json','G10_G11_VALIDATION.json','G10_RUNTIME_ADMISSION.json','G11_RUNTIME_ADMISSION.json'})
    payload={
      'schema_version':SCHEMA_VERSION,'run_id':a.run_id,'lineage_id':LINEAGE_ID,
      'status':'PASS' if not errors else 'INCOMPLETE','gates':{'M4-G10':'PASS' if not errors else 'INCOMPLETE','M4-G11':'PASS' if not errors else 'INCOMPLETE'},
      'freeze_event_chain':event_chain,'memory_witness_chain':mem_chain,
      'fixture_results':{'M4-FX-32':'PASS_FAIL_CLOSED' if not errors else 'INCOMPLETE','M4-FX-33':'PASS_FAIL_CLOSED' if not errors else 'INCOMPLETE','M4-FX-34':'PASS' if not errors else 'INCOMPLETE','M4-FX-35':'PASS_FAIL_CLOSED' if not errors else 'INCOMPLETE','M4-FX-36':'PASS_FAIL_CLOSED' if not errors else 'INCOMPLETE'},
      'claim_boundary':{'synthetic_decoy_only':True,'private_sister_state_read':False,'external_network_attempted':False,'raw_garage_payload_in_active_memory':False,'automatic_trust':False},
      'evidence':[{'path':p.relative_to(root).as_posix(),'sha256':sha256_file(p),'bytes':p.stat().st_size} for p in files],
      'errors':errors,
    }
    a.output.parent.mkdir(parents=True,exist_ok=True); a.output.write_text(json.dumps(payload,indent=2,sort_keys=True)+'\n',encoding='utf-8')
    validation={'schema_version':SCHEMA_VERSION,'gate_ids':['M4-G10','M4-G11'],'status':'PASS' if not errors else 'FAIL_G10_G11_DIRECT_EVIDENCE_VALIDATION','errors':errors,'direct_evidence_sha256':sha256_file(a.output)}
    a.validation_output.parent.mkdir(parents=True,exist_ok=True); a.validation_output.write_text(json.dumps(validation,indent=2,sort_keys=True)+'\n',encoding='utf-8')
    print(json.dumps(validation,indent=2,sort_keys=True))
    return 0 if not errors else 2


if __name__=='__main__': raise SystemExit(main())
