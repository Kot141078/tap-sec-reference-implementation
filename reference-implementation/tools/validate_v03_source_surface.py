#!/usr/bin/env python3
from __future__ import annotations
import argparse, ast, json
from pathlib import Path
REQUIRED=[
  'src/tapsec/m4/supervisor.py','src/tapsec/m4/coordinator.py','src/tapsec/m4/freeze.py','src/tapsec/m4/continuity.py','src/tapsec/m4/launch_lease.py','src/tapsec/m4/fixture_backend.py',
  'tools/merge_m4_fixture_results.py','tools/validate_g04_single_writer_v0326.py','deploy/systemd/supervisor.json.template','tests/test_g04_delegated_single_writer_v0326.py','tests/test_m4_supervisor.py','tests/test_m4_coordinator.py','tests/test_m4_freeze.py','tests/test_m4_continuity.py','tests/test_m4_fixture_backend.py','tests/test_m4_release_coherence.py'
]
def main()->int:
  ap=argparse.ArgumentParser(); ap.add_argument('root',type=Path); a=ap.parse_args(); root=a.root; errors=[]
  for rel in REQUIRED:
    p=root/rel
    if not p.is_file() or p.stat().st_size<80: errors.append({'path':rel,'error':'MISSING_OR_PLACEHOLDER'}); continue
    if p.suffix=='.py':
      try: tree=ast.parse(p.read_text(encoding='utf-8'))
      except SyntaxError as e: errors.append({'path':rel,'error':f'SYNTAX:{e.lineno}'}); continue
      if rel.endswith('fixture_backend.py'):
        names={n.name for n in ast.walk(tree) if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef))}
        if not ({'run_fixture','M4FixtureRunner'}&names): errors.append({'path':rel,'error':'NO_FIXTURE_ENTRYPOINT'})
  for rel in ('src/tapsec/services/state.py','src/tapsec/services/authority.py','src/tapsec/services/memory.py'):
    p=root/rel
    if not p.is_file() or 'coordinator' not in p.read_text(encoding='utf-8').lower(): errors.append({'path':rel,'error':'COORDINATOR_NOT_INTEGRATED'})
  result={'status':'PASS' if not errors else 'FAIL_IMPLEMENTATION_PREFLIGHT','errors':errors}
  print(json.dumps(result)); return 0 if not errors else 2
if __name__=='__main__': raise SystemExit(main())
