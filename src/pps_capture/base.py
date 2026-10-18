"""Common capture-adapter contract (SAD A-03, section 6.1)."""

from abc import ABC, abstractmethod
from collections.abc import Mapping
from uuid import UUID


class CaptureAdapter(ABC):
    """Interface implemented by Ethernet, Wi-Fi, and BLE capture adapters."""

    @abstractmethod
    def capabilities(self) -> Mapping[str, object]:
        """Describe supported modes, link types, and adapter-specific limits."""

    @abstractmethod
    def start(
        self, session_id: UUID, interface_id: str, options: Mapping[str, object]
    ) -> None:
        """Start capture for a session using a host interface and validated options.

        Options describe capture settings, never arbitrary executables or paths.
        Concrete adapters own acquisition; this contract performs no capture.
        """

    @abstractmethod
    def stop(self, session_id: UUID) -> None:
        """Stop the specified session and release its capture resources."""
