from __future__ import annotations

import time
from typing import Any, Literal
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field, model_validator

from .crypto import ed25519_sign, ed25519_verify, random_nonce, sha256_hex


PROTOCOL_VERSION = "tap-ipc-2"


class IPCModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class IPCRequest(IPCModel):
    version: Literal["tap-ipc-2"] = PROTOCOL_VERSION
    request_id: str = Field(default_factory=lambda: str(uuid4()))
    client_id: str
    role: str
    service: str
    method: str
    sequence: int = Field(gt=0)
    sent_at: float = Field(default_factory=time.time)
    nonce: str = Field(default_factory=random_nonce, min_length=16, max_length=128)
    params: dict[str, Any] = Field(default_factory=dict)
    signature: str = ""

    def unsigned(self) -> dict[str, Any]:
        return self.model_dump(exclude={"signature"}, mode="json")

    @property
    def request_hash(self) -> str:
        return sha256_hex(self.unsigned())

    def sign(self, key: Ed25519PrivateKey) -> "IPCRequest":
        return self.model_copy(update={"signature": ed25519_sign(key, self.unsigned())})

    def verify(self, key: Ed25519PublicKey) -> None:
        ed25519_verify(key, self.unsigned(), self.signature)


class IPCErrorPayload(IPCModel):
    code: str
    message: str
    retryable: bool = False
    details: dict[str, Any] = Field(default_factory=dict)


class IPCResponse(IPCModel):
    version: Literal["tap-ipc-2"] = PROTOCOL_VERSION
    request_id: str
    service: str
    server_sequence: int = Field(ge=0)
    sent_at: float = Field(default_factory=time.time)
    status: Literal["OK", "ERROR"]
    result: dict[str, Any] | list[Any] | str | int | float | bool | None = None
    error: IPCErrorPayload | None = None
    request_hash: str
    signature: str = ""

    @model_validator(mode="after")
    def validate_result_or_error(self) -> "IPCResponse":
        if self.status == "OK" and self.error is not None:
            raise ValueError("successful response cannot contain error")
        if self.status == "ERROR" and self.error is None:
            raise ValueError("error response requires error payload")
        return self

    def unsigned(self) -> dict[str, Any]:
        return self.model_dump(exclude={"signature"}, mode="json")

    def sign(self, key: Ed25519PrivateKey) -> "IPCResponse":
        return self.model_copy(update={"signature": ed25519_sign(key, self.unsigned())})

    def verify(self, key: Ed25519PublicKey) -> None:
        ed25519_verify(key, self.unsigned(), self.signature)
