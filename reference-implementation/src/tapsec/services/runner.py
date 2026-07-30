from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import threading
from pathlib import Path

from .anchor import build_anchor_service
from .authority import build_authority_service
from .config import ServiceConfig
from .memory import build_memory_service
from .server import AuthenticatedServiceServer
from .state import build_state_service
from .witness import build_witness_service
from ..host.security import apply_service_hardening


BUILDERS = {
    "anchor": build_anchor_service,
    "witness": build_witness_service,
    "state": build_state_service,
    "authority": build_authority_service,
    "memory": build_memory_service,
}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", required=True, type=Path)
    args = parser.parse_args()
    config = ServiceConfig.load(args.config)
    builder = BUILDERS.get(config.service_type)
    if builder is None:
        raise SystemExit(f"unknown service type {config.service_type!r}")
    store, app = builder(config)
    server = AuthenticatedServiceServer(config, store, app)
    host_security = apply_service_hardening(config.host_hardening)

    pid_file = config.metadata.get("pid_file")
    if pid_file:
        Path(pid_file).write_text(f"{os.getpid()}\n", encoding="ascii")
        os.chmod(pid_file, 0o600)

    def request_shutdown(signum: int, frame: object) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, request_shutdown)
    signal.signal(signal.SIGINT, request_shutdown)
    print(json.dumps({"service": config.service_id, "pid": os.getpid(), "socket": config.socket_path, "host_security": host_security.as_dict()}), flush=True)
    try:
        server.serve_forever(poll_interval=0.1)
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
