#!/usr/bin/env python3
from pathlib import Path
import re
BASE=Path(__file__).resolve().parents[1]
ORDER=['TRANCHE_II_PACKAGE_INDEX.md']+[next(BASE.glob(f'{n:02d}_*.md')).name for n in range(10,25)]+['QA_REPORT.md','RELEASE_NOTES.md','SOURCE_MAP.md','REFERENCES.md']
def strip(text): return re.sub(r'\A---\n.*?\n---\n+','',text,count=1,flags=re.S)
header="""---
title: "Temporal AI Presence — Tranche II v0.4 Combined"
version: "0.4"
status: "PRE-NORMATIVE / NOT PRODUCTION READY"
language: "ru"
---

# Temporal AI Presence — Tranche II v0.4

Convenience reading view. Machine registries, executable artefacts, formal files, review packets, evidence binding and manifest remain separate. A synthetic PASS does not establish production safety, and blocked normative gates remain blocked.
"""
parts=[header.strip()]
for name in ORDER:
    p=BASE/name
    if not p.exists(): raise SystemExit(f'missing {name}')
    parts.append(f'<!-- BEGIN {name} -->\n\n{strip(p.read_text(encoding="utf-8")).strip()}\n\n<!-- END {name} -->')
out='\n\n---\n\n'.join(parts)+'\n'; (BASE/'TEMPORAL_AI_PRESENCE_TRANCHE_II_COMBINED.md').write_text(out,encoding='utf-8'); print(f'wrote {len(out.encode())} bytes from {len(ORDER)} documents')
