"""Minimal agent-local capture session model (SAD A-02)."""

from dataclasses import dataclass
from datetime import datetime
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
