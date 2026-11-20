
"""Run Zeek on a completed capture session and store the results with it (FR-07, SAD A-05).

Layout under the agent's results root:
    <results_root>/<session_id>/zeek/*.log        Zeek output
    <results_root>/<session_id>/analysis.json     status, logs, alerts

Analyzer failure is recorded here with a stable error code and never changes
the capture session's own outcome.
"""

import json
import subprocess
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path

from scapy.error import Scapy_Exception

from pps_agent.encryption import readable_capture
from pps_analysis.anomaly import AnomalyConfig, detect_anomalies
from pps_analysis.traffic import extract_traffic_from_pcap
from pps_analysis.zeek_runner import ZeekUnavailableError, run_zeek
from pps_contracts.alerts import SOURCE_ZEEK, Alert

EXPECTED_LOGS = ("conn", "dns", "http", "notice")
RESULT_FILE = "analysis.json"


class AnalysisStatus(StrEnum):
    SUCCEEDED = "succeeded"
    FAILED = "failed"


class AnalysisError(StrEnum):
    CAPTURE_MISSING = "capture_missing"
    CAPTURE_UNREADABLE = "capture_unreadable"
    ZEEK_UNAVAILABLE = "zeek_unavailable"
    ZEEK_FAILED = "zeek_failed"
    TIMEOUT = "timeout"


@dataclass
class AnalysisResult:
    session_id: str
    agent_id: str
    status: AnalysisStatus
    finished_at: datetime
    logs: list[str] = field(default_factory=list)
    missing_logs: list[str] = field(default_factory=list)
    alerts: list[Alert] = field(default_factory=list)
    error: AnalysisError | None = None
    detail: str = ""

    def to_dict(self) -> dict:
        return {
            "session_id": self.session_id,
            "agent_id": self.agent_id,
            "status": self.status.value,
            "finished_at": self.finished_at.isoformat(),
            "logs": self.logs,
            "missing_logs": self.missing_logs,
            "alerts": [a.to_dict() for a in self.alerts],
            "error": self.error.value if self.error else None,
            "detail": self.detail,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "AnalysisResult":
        return cls(
            session_id=data["session_id"],
            agent_id=data["agent_id"],
            status=AnalysisStatus(data["status"]),
            finished_at=datetime.fromisoformat(data["finished_at"]),
            logs=data["logs"],
            missing_logs=data["missing_logs"],
            alerts=[Alert.from_dict(a) for a in data["alerts"]],
            error=AnalysisError(data["error"]) if data["error"] else None,
            detail=data["detail"],
        )


def parse_notices(notice_log: Path, agent_id: str, session_id: str) -> list[Alert]:
    """Convert Zeek notice.log JSON lines into source-labelled alerts."""
    alerts = []
    for line in notice_log.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        entry = json.loads(line)
        alerts.append(Alert(
            source=SOURCE_ZEEK,
            kind=entry.get("note", "unknown"),
            message=entry.get("msg", ""),
            time=datetime.fromtimestamp(entry["ts"], UTC),
            agent_id=agent_id,
            session_id=session_id,
            src=entry.get("src") or entry.get("id.orig_h"),
            dst=entry.get("dst") or entry.get("id.resp_h"),
        ))
    return alerts


def analyze_capture(
    pcap: Path, session_id: str, agent_id: str, results_root: Path, runner=run_zeek
) -> AnalysisResult:
    """Analyse one closed capture file and persist the result next to its logs.

    An encrypted capture stays encrypted on disk; Zeek reads a temporary decrypted copy.
    """
    pcap = Path(pcap)
    session_dir = Path(results_root) / session_id
    zeek_dir = session_dir / "zeek"

    def finish(status, error=None, detail="", logs=(), alerts=()):
        found = sorted(logs)
        result = AnalysisResult(
            session_id=session_id,
            agent_id=agent_id,
            status=status,
            finished_at=datetime.now(UTC),
            logs=found,
            missing_logs=[n for n in EXPECTED_LOGS if n not in found],
            alerts=list(alerts),
            error=error,
            detail=detail,
        )
        session_dir.mkdir(parents=True, exist_ok=True)
        (session_dir / RESULT_FILE).write_text(
            json.dumps(result.to_dict(), indent=2),
            encoding="utf-8",
        )
        return result

    try:
        # Encrypted captures are decrypted to a temporary file only while read.
        with readable_capture(pcap) as plain:
            zeek = runner(plain, zeek_dir)
            if not zeek.ok:
                return finish(AnalysisStatus.FAILED, AnalysisError.ZEEK_FAILED,
                              zeek.stderr.strip()[-2000:], logs=zeek.logs)
            alerts = (parse_notices(zeek.logs["notice"], agent_id, session_id)
                      if "notice" in zeek.logs else [])
            # Anomaly detection adds to Zeek's alerts; if it fails, the analysis still succeeds.
            detail = ""
            try:
                records = extract_traffic_from_pcap(plain, session_id, agent_id)
                alerts += detect_anomalies(records, agent_id, session_id, AnomalyConfig.from_env())
            except (OSError, ValueError, Scapy_Exception) as exc:
                detail = f"anomaly detection skipped: {exc}"
    except FileNotFoundError:
        return finish(AnalysisStatus.FAILED, AnalysisError.CAPTURE_MISSING, f"capture not found: {pcap}")
    except ZeekUnavailableError as exc:
        return finish(AnalysisStatus.FAILED, AnalysisError.ZEEK_UNAVAILABLE, str(exc))
    except subprocess.TimeoutExpired:
        return finish(AnalysisStatus.FAILED, AnalysisError.TIMEOUT, "zeek timed out")
    except (RuntimeError, ValueError) as exc:  # encrypted capture without the right passphrase
        return finish(AnalysisStatus.FAILED, AnalysisError.CAPTURE_UNREADABLE, str(exc))

    return finish(AnalysisStatus.SUCCEEDED, logs=zeek.logs, alerts=alerts, detail=detail)


def load_result(results_root: Path, session_id: str) -> AnalysisResult | None:
    path = Path(results_root) / session_id / RESULT_FILE
    if not path.is_file():
        return None
    return AnalysisResult.from_dict(json.loads(path.read_text(encoding="utf-8")))
