from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ConfigModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ClientPolicy(ConfigModel):
    client_id: str
    role: str
    public_key_path: str
    allowed_uids: list[int] = Field(default_factory=list)
    allowed_gids: list[int] = Field(default_factory=list)


class DependencyConfig(ConfigModel):
    service_id: str
    socket_path: str
    client_id: str
    role: str
    private_key_path: str
    service_public_key_path: str
    sequence_path: str
    durable_sequence: bool = True


class HostHardeningConfig(ConfigModel):
    expected_uid: int | None = None
    expected_gid: int | None = None
    supplementary_gids: list[int] = Field(default_factory=list)
    require_peer_credentials: bool = False
    runtime_dir_mode: int = 0o700
    runtime_dir_gid: int | None = None
    socket_mode: int = 0o600
    socket_gid: int | None = None
    require_no_new_privs: bool = False
    require_seccomp: bool = False
    seccomp_profile: str = "tapsec-service-denylist-v1"
    set_dumpable_zero: bool = True
    rlimits: dict[str, int] = Field(default_factory=dict)
    isolation_profile: str = "PROCESS_ONLY_SAME_OS_ACCOUNT"
    rollback_anchor_required: bool = False


class ServiceConfig(ConfigModel):
    service_id: str
    service_type: str
    socket_path: str
    database_path: str
    runtime_dir: str
    clients: list[ClientPolicy]
    dependencies: dict[str, DependencyConfig] = Field(default_factory=dict)
    response_signing_key_path: str
    witness_record_signing_key_path: str | None = None
    witness_record_public_key_path: str | None = None
    max_clock_skew_seconds: float = 120.0
    max_message_bytes: int = 1_048_576
    test_mode: bool = False
    host_hardening: HostHardeningConfig = Field(default_factory=HostHardeningConfig)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @classmethod
    def load(cls, path: Path | str) -> "ServiceConfig":
        return cls.model_validate(json.loads(Path(path).read_text(encoding="utf-8")))

    def save(self, path: Path | str) -> None:
        Path(path).write_text(
            json.dumps(self.model_dump(mode="json"), indent=2) + "\n",
            encoding="utf-8",
        )
