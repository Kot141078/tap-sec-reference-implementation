#!/usr/bin/env python3
"""Static fail-closed validator for the v0.3.2.6 G04 integration surface."""
from __future__ import annotations

import argparse
import ast
import json
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    args = parser.parse_args()
    root = args.root.resolve()
    errors: list[str] = []

    supervisor = root / "src/tapsec/m4/supervisor.py"
    campaign = root / "tools/m4_v032_runtime_campaign.py"
    unit = root / "deploy/systemd/katy-supervisor.service.template"
    config = root / "deploy/systemd/supervisor.json.template"
    test = root / "tests/test_g04_delegated_single_writer_v0326.py"
    for path in (supervisor, campaign, unit, config, test):
        if not path.is_file():
            errors.append(f"missing:{path.relative_to(root)}")
    if errors:
        print(json.dumps({"schema_version": 1, "status": "FAIL", "errors": errors}, sort_keys=True))
        return 2

    try:
        tree = ast.parse(supervisor.read_text(encoding="utf-8"))
    except SyntaxError as exc:
        errors.append(f"supervisor_syntax:{exc.lineno}")
        tree = ast.parse("pass")
    names = {node.name for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.ClassDef))}
    required_names = {
        "CgroupV2Supervisor",
        "resolve_delegated_layout",
        "supervisor_rpc_call",
        "validate_rpc_request",
        "run_service",
    }
    for name in sorted(required_names - names):
        errors.append(f"missing_symbol:{name}")

    campaign_text = campaign.read_text(encoding="utf-8")
    start = campaign_text.find("def run_g04(")
    end = campaign_text.find("\n\ndef run_g10_g11", start)
    body = campaign_text[start:end] if start >= 0 and end > start else ""
    if "supervisor_rpc_call" not in body:
        errors.append("g04_not_rpc_client")
    forbidden = (
        'cgroup.subtree_control").write_text',
        'memory.max").write_text',
        'cpu.max").write_text',
        'pids.max").write_text',
        'cgroup.procs").write_text',
    )
    for marker in forbidden:
        if marker in body:
            errors.append(f"controller_direct_cgroup_write:{marker}")

    unit_text = unit.read_text(encoding="utf-8")
    for marker in (
        "User=katy-supervisor",
        "Delegate=cpu memory pids",
        "DelegateSubgroup=supervisor",
        "RestrictAddressFamilies=AF_UNIX",
        "NoNewPrivileges=yes",
        "CapabilityBoundingSet=\n",
        "KillMode=control-group",
        "OOMPolicy=continue",
    ):
        if marker not in unit_text:
            errors.append(f"unit_missing:{marker.strip()}")

    payload = json.loads(config.read_text(encoding="utf-8"))
    if payload.get("allowed_controller_uids") != [0]:
        errors.append("controller_uid_not_root_only")
    if payload.get("socket_path") != "/run/katy/supervisor/control.sock":
        errors.append("unexpected_control_socket")

    result = {
        "schema_version": 1,
        "status": "PASS" if not errors else "FAIL_G04_SINGLE_WRITER_SURFACE",
        "errors": errors,
        "claim_boundary": {
            "static_validation_is_runtime_enforcement": False,
            "actual_katy_g04_passed": False,
        },
    }
    print(json.dumps(result, sort_keys=True))
    return 0 if not errors else 2


if __name__ == "__main__":
    raise SystemExit(main())
