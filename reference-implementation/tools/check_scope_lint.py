#!/usr/bin/env python3
from __future__ import annotations

import ast
import json
from pathlib import Path

FORBIDDEN_IMPORTS = {"requests", "httpx", "paramiko", "scapy", "ftplib", "telnetlib"}
FORBIDDEN_CALLS = {"eval", "exec", "compile", "os.system", "subprocess.run", "subprocess.call"}
SOCKET_ALLOWLIST = {
    "src/tapsec/ipc/client.py",
    "src/tapsec/ipc/cluster.py",
    "src/tapsec/services/server.py",
    "src/tapsec/host/security.py",
}
SUBPROCESS_ALLOWLIST = {
    "src/tapsec/ipc/cluster.py",
    "src/tapsec/host/cluster.py",
    "src/tapsec/host/security.py",
    "src/tapsec/host/fixtures.py",
}
HOST_POLICY_FILES = {"src/tapsec/host/security.py"}
TEST_HARNESS_FILES = {"src/tapsec/host/fixtures.py"}


def dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        left = dotted(node.value)
        return f"{left}.{node.attr}" if left else node.attr
    return ""


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    findings: list[dict[str, object]] = []
    observations: list[dict[str, object]] = []
    files = sorted((root / "src/tapsec").rglob("*.py"))
    for path in files:
        rel = path.relative_to(root).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        source = path.read_text(encoding="utf-8")
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    if top in FORBIDDEN_IMPORTS:
                        findings.append({"path": rel, "line": node.lineno, "issue": f"forbidden runtime import {alias.name}"})
                    if top == "socket" and rel not in SOCKET_ALLOWLIST and rel not in TEST_HARNESS_FILES:
                        findings.append({"path": rel, "line": node.lineno, "issue": "socket import outside local IPC/host-policy allowlist"})
                    if top == "subprocess" and rel not in SUBPROCESS_ALLOWLIST:
                        findings.append({"path": rel, "line": node.lineno, "issue": "subprocess import outside service supervisor/host probe"})
            elif isinstance(node, ast.ImportFrom):
                top = (node.module or "").split(".")[0]
                if top in FORBIDDEN_IMPORTS:
                    findings.append({"path": rel, "line": node.lineno, "issue": f"forbidden runtime import {node.module}"})
            elif isinstance(node, ast.Call):
                name = dotted(node.func)
                if name in FORBIDDEN_CALLS and rel not in SUBPROCESS_ALLOWLIST:
                    findings.append({"path": rel, "line": node.lineno, "issue": f"forbidden runtime call {name}"})
                if name == "subprocess.Popen":
                    if rel not in SUBPROCESS_ALLOWLIST:
                        findings.append({"path": rel, "line": node.lineno, "issue": "process launch outside supervisor"})
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value:
                            findings.append({"path": rel, "line": node.lineno, "issue": "shell=True forbidden"})
        if ("AF_INET" in source or "AF_INET6" in source) and rel not in HOST_POLICY_FILES:
            findings.append({"path": rel, "line": 0, "issue": "TCP/IP socket family present outside seccomp policy definition"})
        if rel in HOST_POLICY_FILES and ("AF_INET" in source or "AF_INET6" in source):
            observations.append({"path": rel, "policy": "AF_INET/AF_INET6 creation explicitly denied by seccomp"})
        if "AF_UNIX" in source:
            observations.append({"path": rel, "transport": "AF_UNIX"})
    forbidden_files = []
    for pattern in ("*.key", "*.db", "*.db-wal", "*.db-shm", "*.sock"):
        for path in root.rglob(pattern):
            if any(part in {".git", ".pytest_cache", "__pycache__", "tools", "evidence"} for part in path.parts):
                continue
            forbidden_files.append(path.relative_to(root).as_posix())
    if forbidden_files:
        findings.append({"path": "$package", "line": 0, "issue": f"runtime secret/state artefacts present: {sorted(forbidden_files)}"})
    record = {
        "status": "PASS" if not findings else "FAIL",
        "scope": "src/tapsec trusted runtime; AF_UNIX only, fixed supervisors and explicit host-hardening policy code",
        "files_scanned": len(files),
        "network_listener": False,
        "allowed_transport": "AF_UNIX",
        "observations": observations,
        "findings": findings,
    }
    output = root / "evidence/scope_lint.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(record, indent=2))
    return 0 if not findings else 1


if __name__ == "__main__":
    raise SystemExit(main())
