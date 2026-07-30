from __future__ import annotations
import importlib.util, json, subprocess, sys
from pathlib import Path


def _load_runner(repo_root: Path):
    path=repo_root/'tools/run_tlc.py'
    spec=importlib.util.spec_from_file_location('katy_m4_run_tlc_v0323',path)
    assert spec and spec.loader
    module=importlib.util.module_from_spec(spec); sys.modules[spec.name]=module; spec.loader.exec_module(module)
    return module


def test_m2_profile_is_explicitly_bounded(repo_root: Path):
    model=(repo_root/'formal/M2_WitnessedCommit.tla').read_text(encoding='utf-8')
    assert 'CONSTANTS AllowForgedReceipt, MaxVersion' in model
    assert 'currentVersion < MaxVersion' in model
    assert r'baseVersion \in 0..MaxVersion' in model
    assert r'currentVersion \in 0..MaxVersion' in model
    for name in ('M2_Safe.cfg','M2_Unsafe.cfg'):
        assert 'CONSTANT MaxVersion = 2' in (repo_root/'formal'/name).read_text(encoding='utf-8')


def test_timeout_stream_bytes_are_json_serializable(repo_root: Path, monkeypatch, tmp_path: Path):
    runner=_load_runner(repo_root)
    def boom(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd=['java'], timeout=1, output=b'Progress: ok\n', stderr=b'warn\xff')
    monkeypatch.setattr(runner.subprocess,'run',boom)
    result=runner.run_command(['java'],tmp_path,1)
    assert result['timed_out'] is True
    assert isinstance(result['stdout'],str)
    assert isinstance(result['stderr'],str)
    json.dumps(result)


def test_atomic_json_writer_normalizes_bytes(repo_root: Path, tmp_path: Path):
    runner=_load_runner(repo_root)
    out=tmp_path/'result.json'
    runner.atomic_write_json(out,{'raw':b'abc\xff','path':tmp_path,'items':frozenset({'a','b'})})
    parsed=json.loads(out.read_text(encoding='utf-8'))
    assert parsed['raw'].startswith('abc')
    assert parsed['path']==str(tmp_path)
    assert sorted(parsed['items'])==['a','b']


def test_safe_failure_skips_unsafe_profile(repo_root: Path, monkeypatch, tmp_path: Path):
    runner=_load_runner(repo_root)
    calls=[]
    def fake(command,cwd,timeout):
        calls.append(command)
        if 'tla2sany.SANY' in command:
            return {'command':command,'returncode':0,'stdout':'Semantic processing complete','stderr':'','timed_out':False}
        return {'command':command,'returncode':None,'stdout':'Progress(1): 10 states generated, 8 distinct states found, 1 states left on queue','stderr':'','timed_out':True}
    monkeypatch.setattr(runner,'run_command',fake)
    case=next(row for row in runner.MODEL_CASES if row.model_id=='M2_WITNESSED_COMMIT_REGRESSION')
    row=runner.check_case(java=tmp_path/'java',jar=tmp_path/'jar',formal_dir=repo_root/'formal',output_dir=tmp_path/'out',case=case,timeout=1)
    assert row['safe_classification']['failure_class']=='SAFE_TLC_TIMEOUT'
    assert row['unsafe']['skipped'] is True
    assert row['unsafe']['skip_reason']=='SKIPPED_DUE_TO_SAFE_PROFILE_FAILURE'
    assert len(calls)==2


def test_progress_statistics_survive_timeout_capture(repo_root: Path):
    runner=_load_runner(repo_root)
    text='Progress(13696056) at now: 150,656,580 states generated (x), 95,872,367 distinct states found (x), 8 states left on queue.'
    stats=runner.parse_statistics(text)
    assert stats['generated_states']==150656580
    assert stats['distinct_states']==95872367
    assert stats['states_left_on_queue']==8
    assert stats['statistics_source']=='progress'


def test_finiteness_validator_passes(repo_root: Path, tmp_path: Path):
    output=tmp_path/'finiteness.json'
    completed=subprocess.run([sys.executable,str(repo_root/'tools/validate_formal_finiteness_v0323.py'),str(repo_root),'--output',str(output)],capture_output=True,text=True,check=False)
    assert completed.returncode==0, completed.stdout+completed.stderr
    assert json.loads(output.read_text(encoding='utf-8'))['status']=='PASS'

    surface=tmp_path/'surface.json'
    validated=subprocess.run([sys.executable,str(repo_root/'tools/validate_v032_source_surface.py'),str(repo_root),'--output',str(surface)],capture_output=True,text=True,check=False)
    assert validated.returncode==0, validated.stdout+validated.stderr
    assert json.loads(surface.read_text(encoding='utf-8'))['status']=='PASS'
