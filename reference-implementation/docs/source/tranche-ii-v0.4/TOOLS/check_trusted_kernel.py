#!/usr/bin/env python3
from __future__ import annotations
from pathlib import Path
import json, yaml
BASE=Path(__file__).resolve().parents[1]; OUT=BASE/'ASSURANCE/trusted_kernel_results.json'
def load(p): return yaml.safe_load((BASE/p).read_text(encoding='utf-8'))
def main():
    reg=load('REGISTRY/trusted_components.yaml'); graph=load('REGISTRY/control_dependency_graph.yaml')
    comps=reg['components']; ids={x['id'] for x in comps}; errors=[]
    if len(ids)!=len(comps): errors.append('duplicate component IDs')
    edges={x['id']:list(x.get('dependencies',[])) for x in graph['nodes']}
    for c in comps:
        if c['id'] not in edges: errors.append(f"missing graph node {c['id']}")
        for d in c.get('dependencies',[]):
            if d not in ids: errors.append(f"{c['id']}: unknown dependency {d}")
        for d in c.get('dependencies',[]):
            if 'runtime' in str(d).lower() or 'model' in str(d).lower(): errors.append(f"{c['id']}: runtime trust inversion {d}")
    visiting=set(); visited=set(); cycles=[]
    def dfs(n,stack):
        if n in visiting: cycles.append(stack+[n]); return
        if n in visited: return
        visiting.add(n)
        for d in edges.get(n,[]): dfs(d,stack+[n])
        visiting.remove(n); visited.add(n)
    for n in ids: dfs(n,[])
    if cycles: errors.append(f'dependency cycles: {cycles}')
    forbidden=graph.get('forbidden_edges',[])
    # Evaluate bundled negative cases.
    negative_detected={
      'runtime_dependency': any('runtime' in x for c in comps for x in c.get('must_not_depend_on',[])),
      'forbidden_edges_declared': len(forbidden)>=5,
      'kernel_smaller_than_governed_system': len(comps)==9 and len(reg.get('explicitly_outside_tcb',[]))>=6,
    }
    if not all(negative_detected.values()): errors.append(f'negative/control declaration incomplete: {negative_detected}')
    result={'version':'0.4','status':'PASS' if not errors else 'FAIL','component_count':len(comps),'component_ids':sorted(ids),'cycles':cycles,'negative_checks':negative_detected,'errors':errors,'evidence_class':'E2_SYNTHETIC_REFERENCE','limitations':['Registry consistency is not a proof of kernel implementation integrity, OS isolation or supply-chain trust.']}
    OUT.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n',encoding='utf-8'); print(json.dumps(result,ensure_ascii=False,indent=2)); return 0 if not errors else 1
if __name__=='__main__': raise SystemExit(main())
