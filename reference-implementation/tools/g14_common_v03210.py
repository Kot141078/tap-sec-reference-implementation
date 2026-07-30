#!/usr/bin/env python3
from __future__ import annotations
import hashlib,json,os,tempfile
from pathlib import Path
from typing import Any
LINEAGE_ID="urn:uuid:6a711935-1359-4382-a1ad-31f5aefd9782"
RELEASE_ID="TAP_SEC_REFERENCE_IMPLEMENTATION_M4_v0_3_2"
def sha256_file(path:Path)->str:
 h=hashlib.sha256()
 with path.open("rb") as f:
  for chunk in iter(lambda:f.read(1024*1024),b""): h.update(chunk)
 return h.hexdigest()
def canonical_bytes(value:Any)->bytes:
 return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode("utf-8")
def atomic_json(path:Path,value:Any)->None:
 path.parent.mkdir(parents=True,exist_ok=True)
 fd,tmp=tempfile.mkstemp(prefix=path.name+".",dir=path.parent)
 try:
  with os.fdopen(fd,"w",encoding="utf-8",newline="\n") as h:
   json.dump(value,h,ensure_ascii=False,indent=2,sort_keys=True); h.write("\n"); h.flush(); os.fsync(h.fileno())
  os.replace(tmp,path)
  dfd=os.open(path.parent,os.O_RDONLY); os.fsync(dfd); os.close(dfd)
 finally:
  if os.path.exists(tmp): os.unlink(tmp)
def load_json(path:Path): return json.loads(path.read_text(encoding="utf-8"))
def verify_manifest(root:Path,manifest_name:str)->list[str]:
 m=load_json(root/manifest_name); errors=[]
 for row in m.get("files",[]):
  p=root/row["path"]
  if not p.is_file(): errors.append("missing:"+row["path"]); continue
  if p.stat().st_size!=row["bytes"]: errors.append("size:"+row["path"])
  if sha256_file(p)!=row["sha256"]: errors.append("sha256:"+row["path"])
 return errors
