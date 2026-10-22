"""Minimal agent-local capture session model (SAD A-02, FR-13)."""

from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID


@dataclass
class Session:
    """Capture metadata; timestamps are timezone-aware UTC datetimes.

    The coordinator supplies the identity and start time. ``stop_time`` remains
    unset until capture ends. ``file_path`` is an agent-local artifact path,
    not a path supplied through the capture adapter or a public API.
    """

    id: UUID
    interface: str
    start_time: datetime
    file_path: Path
    stop_time: datetime | None = None
    agent_id: str = "local"
    packet_count: int = 0
    byte_count: int = 0
    artifacts_expired: bool = False
    status: str = "completed"

    def to_dict(self) -> dict:
        return {
            "id": str(self.id),
            "interface": self.interface,
            "start_time": self.start_time.isoformat(),
            "stop_time": self.stop_time.isoformat() if self.stop_time else None,
            "file_path": str(self.file_path),
            "agent_id": self.agent_id,
            "packet_count": self.packet_count,
            "byte_count": self.byte_count,
            "artifacts_expired": self.artifacts_expired,
            "status": self.status,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Session":
        start_time = datetime.fromisoformat(data["start_time"]).astimezone(UTC)
        stop_time = (
            datetime.fromisoformat(data["stop_time"]).astimezone(UTC)
            if data.get("stop_time")
            else None
        )
        return cls(
            id=UUID(data["id"]) if isinstance(data["id"], str) else data["id"],
            interface=data["interface"],
            start_time=start_time,
            file_path=Path(data["file_path"]),
            stop_time=stop_time,
            agent_id=data.get("agent_id", "local"),
            packet_count=data.get("packet_count", 0),
            byte_count=data.get("byte_count", 0),
            artifacts_expired=bool(data.get("artifacts_expired", False)),
            status=data.get("status", "completed"),
        )
