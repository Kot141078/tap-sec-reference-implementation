#!/usr/bin/env python3
"""Narrow JSON-line AF_UNIX client for live G10/G11 services."""

from __future__ import annotations

import argparse
import json
import socket
from pathlib import Path


def call(path: Path, payload: dict) -> dict:
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(10)
    sock.connect(str(path))
    sock.sendall((json.dumps(payload, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8"))
    chunks=[]
    while True:
        chunk=sock.recv(4096)
        if not chunk: break
        chunks.append(chunk)
        if b"\n" in chunk: break
    sock.close()
    value=json.loads(b"".join(chunks).split(b"\n",1)[0].decode("utf-8"))
    if not isinstance(value,dict): raise RuntimeError("response not object")
    return value


def main() -> int:
    p=argparse.ArgumentParser()
    p.add_argument("--socket", type=Path, required=True)
    p.add_argument("--request", type=Path)
    p.add_argument("--json")
    p.add_argument("--output", type=Path)
    a=p.parse_args()
    if bool(a.request) == bool(a.json):
        raise SystemExit("provide exactly one of --request/--json")
    payload=json.loads(a.request.read_text(encoding="utf-8") if a.request else a.json)
    result=call(a.socket,payload)
    text=json.dumps(result,ensure_ascii=False,indent=2,sort_keys=True)+"\n"
    if a.output:
        a.output.parent.mkdir(parents=True,exist_ok=True); a.output.write_text(text,encoding="utf-8")
    print(text,end="")
    return 0 if result.get("status") in {"PASS","PASS_FAIL_CLOSED"} else 2


if __name__ == "__main__":
    raise SystemExit(main())
