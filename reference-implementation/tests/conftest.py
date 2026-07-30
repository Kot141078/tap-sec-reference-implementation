from pathlib import Path

import pytest


@pytest.fixture
def repo_root() -> Path:
    return Path(__file__).resolve().parents[1]


@pytest.fixture
def m2_cluster(tmp_path: Path, repo_root: Path):
    from tapsec.ipc import ServiceCluster

    cluster = ServiceCluster(tmp_path / "m2-cluster", source_root=repo_root, test_mode=True)
    cluster.start()
    try:
        yield cluster
    finally:
        cluster.stop()
