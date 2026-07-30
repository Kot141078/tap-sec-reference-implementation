from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class TrustedKernelComponent(ABC):
    component_id: str

    @abstractmethod
    def health(self) -> dict[str, Any]:
        raise NotImplementedError
