"""Alert record shared by the agent (producer) and central dashboard (consumer).

FR-10: every Zeek notice and anomaly flag becomes an alert labelled by source and agent.
"""

from dataclasses import asdict, dataclass
from datetime import UTC, datetime

SOURCE_ZEEK = "zeek"
SOURCE_ANOMALY = "anomaly"


@dataclass(frozen=True)
class Alert:
    source: str
    kind: str
    message: str
    time: datetime
    agent_id: str
    session_id: str
    src: str | None = None
    dst: str | None = None

    def to_dict(self) -> dict:
        data = asdict(self)
        data["time"] = self.time.isoformat()
        return data

    @classmethod
    def from_dict(cls, data: dict) -> "Alert":
        time = datetime.fromisoformat(data["time"]).astimezone(UTC)
        return cls(**{**data, "time": time})
