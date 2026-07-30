from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from tapsec.errors import KeyCustodyError
from tapsec.ipc import IPCClient, ServiceCluster


def test_services_have_distinct_processes_databases_and_private_sockets(m2_cluster):
    topology = m2_cluster.topology()
    assert topology["distinct_pids"] == 4
    assert topology["distinct_databases"] == 4
    assert topology["transport"] == "AF_UNIX"
    assert topology["network_listener"] is False
    for service in topology["services"].values():
        assert service["socket_mode"] == "0o600"
        assert service["database_mode"] == "0o600"


def test_pairwise_keys_and_key_directory_are_private(m2_cluster):
    assert stat.S_IMODE(m2_cluster.key_dir.stat().st_mode) == 0o700
    keys = list(m2_cluster.private_key_dir.rglob("*.key"))
    assert len(keys) >= 1
    assert all(stat.S_IMODE(path.stat().st_mode) == 0o600 for path in keys)
    assert len({path.read_bytes() for path in keys}) == len(keys)


def test_broad_key_permissions_fail_closed(tmp_path: Path, repo_root: Path):
    cluster = ServiceCluster(tmp_path / "cluster", source_root=repo_root)
    spec = cluster.client_specs[("state", "runtime")]
    key = Path(spec["key_path"])
    os.chmod(key, 0o644)
    with pytest.raises(KeyCustodyError):
        IPCClient(
            service="state",
            socket_path=spec["socket_path"],
            client_id=spec["client_id"],
            role=spec["role"],
            key_path=spec["key_path"],
            service_public_key_path=spec["service_public_key_path"],
            sequence_path=spec["sequence_path"],
        )


def test_service_refuses_to_replace_regular_file_at_socket_path(tmp_path: Path, repo_root: Path):
    cluster = ServiceCluster(tmp_path / "cluster", source_root=repo_root)
    socket_path = cluster.runtime_dir / "witness.sock"
    socket_path.write_text("not a socket", encoding="utf-8")
    with pytest.raises(RuntimeError, match="non-socket"):
        cluster.start_service("witness", timeout=3)
    cluster.stop()
