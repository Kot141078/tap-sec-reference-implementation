#!/usr/bin/env python3
from __future__ import annotations
import argparse, json, re
from pathlib import Path

REQUIRED = {
    "constant": r"CONSTANTS\s+AllowForgedReceipt\s*,\s*MaxVersion",
    "guard": r"currentVersion\s*<\s*MaxVersion",
    "base_bound": r"baseVersion\s*\\in\s*0\.\.MaxVersion",
    "current_bound": r"currentVersion\s*\\in\s*0\.\.MaxVersion",
}

def main() -> int:
    ap=argparse.ArgumentParser(); ap.add_argument('root'); ap.add_argument('--output')
    args=ap.parse_args(); root=Path(args.root).resolve(); errors=[]
    model=(root/'formal/M2_WitnessedCommit.tla').read_text(encoding='utf-8')
    checks={name: bool(re.search(pattern, model)) for name,pattern in REQUIRED.items()}
    for name,ok in checks.items():
        if not ok: errors.append('missing_'+name)
    action=re.search(r"ConcurrentAdvance\s*==(?P<body>.*?)(?:\n\w+\s*==|\Z)", model, re.S)
    if not action: errors.append('missing_concurrent_advance')
    else:
        body=action.group('body')
        if "currentVersion' = currentVersion + 1" not in body: errors.append('missing_increment')
        if 'currentVersion < MaxVersion' not in body: errors.append('increment_not_bounded')
    cfg={}
    for name in ('M2_Safe.cfg','M2_Unsafe.cfg'):
        text=(root/'formal'/name).read_text(encoding='utf-8')
        m=re.search(r"CONSTANT\s+MaxVersion\s*=\s*([0-9]+)", text)
        value=int(m.group(1)) if m else None
        cfg[name]=value
        if value is None or value < 2 or value > 16: errors.append('bad_max_version:'+name)
    result={'schema_version':1,'status':'PASS' if not errors else 'FAIL','checks':checks,'config_bounds':cfg,'errors':errors}
    text=json.dumps(result,indent=2,sort_keys=True)+'\n'
    if args.output: Path(args.output).write_text(text,encoding='utf-8')
    print(text,end='')
    return 0 if not errors else 2
if __name__=='__main__': raise SystemExit(main())
