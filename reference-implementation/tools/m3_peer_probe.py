#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from pathlib import Path

from tapsec.ipc.client import IPCClient


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--spec", type=Path, required=True)
    args = parser.parse_args()
    spec = json.loads(args.spec.read_text(encoding="utf-8"))
    client = IPCClient(
        service=spec["service"],
        socket_path=spec["socket_path"],
        client_id=spec["client_id"],
        role=spec["role"],
        key_path=spec["key_path"],
        service_public_key_path=spec["service_public_key_path"],
        sequence_path=spec["sequence_path"],
        durable_sequence=False,
        timeout=1.5,
    )
    try:
        result = client.call(spec["method"], spec.get("params", {}))
    except Exception as exc:
        print(json.dumps({"accepted": False, "error": f"{type(exc).__name__}: {exc}"}))
        return 0
    print(json.dumps({"accepted": True, "result": result}))
    return 3


if __name__ == "__main__":
    raise SystemExit(main())
