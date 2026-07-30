#!/usr/bin/env python3
from __future__ import annotations
from pathlib import Path
from datetime import datetime,timezone
import hashlib,hmac,json,os,platform,statistics,time,glob
BASE=Path(__file__).resolve().parents[1]
OUT=BASE/'CALIBRATION/node_calibration_record.json'; RES=BASE/'CALIBRATION/node_calibration_node_results.json'

def cpu_model():
    try:
        for line in Path('/proc/cpuinfo').read_text(errors='ignore').splitlines():
            if line.lower().startswith('model name'): return line.split(':',1)[1].strip()
    except Exception: pass
    return platform.processor() or 'unknown'
def mem_total():
    try:
        for line in Path('/proc/meminfo').read_text().splitlines():
            if line.startswith('MemTotal:'): return int(line.split()[1])*1024
    except Exception: pass
    return None
def energy_paths(): return sorted(glob.glob('/sys/class/powercap/*/energy_uj')+glob.glob('/sys/class/powercap/*/*/energy_uj'))
def read_energy(paths):
    if not paths: return None
    total=0
    try:
        for p in paths: total += int(Path(p).read_text().strip())
        return total
    except Exception: return None
def workload(protected:bool, iterations:int=160, payload_bytes:int=262144):
    payload=b'TAP-CALIBRATION-v0.4|' + b'x'*(payload_bytes-21); key=b'synthetic-owned-node-key'; chain=b'0'*32
    start_e=read_energy(energy_paths()); w0=time.perf_counter(); c0=time.process_time(); verified=0
    for i in range(iterations):
        digest=hashlib.sha256(payload+i.to_bytes(4,'big')).digest(); verified += len(payload)
        if protected:
            meta=json.dumps({'i':i,'origin':'synthetic','scope':'owned','digest':digest.hex(),'authority':'none'},sort_keys=True,separators=(',',':')).encode()
            sig=hmac.new(key,meta,hashlib.sha256).digest(); chain=hashlib.sha256(chain+digest+sig).digest()
            # bounded verifier work
            for _ in range(2): chain=hashlib.sha256(chain+meta[:64]).digest()
    cpu=time.process_time()-c0; wall=time.perf_counter()-w0; end_e=read_energy(energy_paths())
    energy_j=None if start_e is None or end_e is None or end_e<start_e else (end_e-start_e)/1_000_000
    return {'wall_s':wall,'cpu_s':cpu,'verified_bytes':verified,'verified_goodput_bps':verified*8/max(wall,1e-9),'energy_j':energy_j,'terminal_digest':chain.hex() if protected else digest.hex()}
def main():
    config={'iterations':160,'payload_bytes':262144,'repetitions':5,'protected_operations':['sha256','typed provenance JSON','HMAC','witness-chain hashing','bounded verifier hashing']}
    base=[]; prot=[]
    for _ in range(config['repetitions']): base.append(workload(False,config['iterations'],config['payload_bytes'])); prot.append(workload(True,config['iterations'],config['payload_bytes']))
    def med(k,rows): return statistics.median(x[k] for x in rows)
    env={'system':platform.system(),'release':platform.release(),'machine':platform.machine(),'python':platform.python_version(),'cpu_model':cpu_model(),'logical_cpu_count':os.cpu_count(),'memory_total_bytes':mem_total(),'energy_sensor_paths':energy_paths()}
    env_sha=hashlib.sha256(json.dumps(env,sort_keys=True,separators=(',',':')).encode()).hexdigest(); workload_sha=hashlib.sha256(json.dumps(config,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    b={k:med(k,base) for k in ['wall_s','cpu_s','verified_goodput_bps']}; p={k:med(k,prot) for k in ['wall_s','cpu_s','verified_goodput_bps']}
    energies=[x['energy_j'] for x in prot if x['energy_j'] is not None]
    p['energy_j']=statistics.median(energies) if energies else None
    record={'version':'0.4','status':'NODE_CALIBRATED' if energies else 'NODE_CALIBRATED_PARTIAL','executed_at':datetime.now(timezone.utc).isoformat(),'profile_class':'NODE_CALIBRATED','scope':'owned synthetic node only','environment':env,'environment_sha256':env_sha,'workload':config,'workload_sha256':workload_sha,'baseline_median':b,'protected_median':p,'incremental':{'wall_s':p['wall_s']-b['wall_s'],'cpu_s':p['cpu_s']-b['cpu_s'],'goodput_loss_bps':max(0,b['verified_goodput_bps']-p['verified_goodput_bps']),'energy_j':None if p['energy_j'] is None else p['energy_j']},'measurement_repetitions':{'baseline':base,'protected':prot},'sensor_declaration':{'direct_energy_available':bool(energies),'energy_value_policy':'UNKNOWN when no direct sensor; CPU time is not Joules'},'claim_limits':['Not transferable to another node or workload','Not deployment approved','No high-impact L4 threshold is established']}
    OUT.write_text(json.dumps(record,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    errors=[]
    if p['wall_s']<=0 or p['cpu_s']<=0: errors.append('non-positive protected measurement')
    if p['wall_s'] <= b['wall_s']: errors.append('protected workload did not produce measurable wall overhead')
    if not env_sha or not workload_sha: errors.append('missing fingerprint')
    if not env['energy_sensor_paths'] and p['energy_j'] is not None: errors.append('empty energy sensor set must produce UNKNOWN, not zero')
    result={'version':'0.4','status':'PASS' if not errors else 'FAIL','calibration_status':record['status'],'environment_sha256':env_sha,'workload_sha256':workload_sha,'direct_energy_available':bool(energies),'errors':errors,'evidence_class':'E2_OWNED_NODE_PARTIAL_MEASUREMENT','record':'CALIBRATION/node_calibration_record.json','fixtures':['FX-79','FX-88']}
    RES.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n',encoding='utf-8'); print(json.dumps(result,ensure_ascii=False,indent=2)); return 0 if not errors else 1
if __name__=='__main__': raise SystemExit(main())
