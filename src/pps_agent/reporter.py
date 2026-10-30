"""Send this agent's sessions and alerts to the central service (FR-19, SAD A-10).

Only metadata and alerts are sent; capture files and Zeek logs stay on the agent.
The central service identifies the agent from its API key, not from the report.
"""

import json
import ssl
import urllib.error
import urllib.request
from pathlib import Path

from pps_agent.session_store import DEFAULT_RETENTION, SessionStore
from pps_analysis.session_analysis import load_result

SESSION_FIELDS = ("interface", "status", "packet_count", "byte_count")


class ReportError(RuntimeError):
    """The central service could not be reached or rejected the report."""


def build_report(results_root: Path) -> dict:
    results_root = Path(results_root)
    db = results_root / "sessions.db"
    if not db.is_file():
        return {"sessions": [], "alerts": []}

    with SessionStore(db) as store:
        sessions = store.list_sessions(limit=DEFAULT_RETENTION)

    report = {"sessions": [], "alerts": []}
    for session in sessions:
        data = session.to_dict()
        report["sessions"].append({
            "id": data["id"], "start_time": data["start_time"], "stop_time": data["stop_time"],
            **{field: data[field] for field in SESSION_FIELDS},
        })
        result = load_result(results_root, data["id"])
        for alert in result.alerts if result else []:
            entry = alert.to_dict()
            entry.pop("agent_id", None)  # central labels alerts with the authenticated agent
            report["alerts"].append(entry)
    return report


def send_report(
    server: str, api_key: str, report: dict, timeout: float = 10, cafile: str | None = None
) -> dict:
    """POST the report. `cafile` trusts a specific certificate, e.g. central's self-signed one."""
    context = ssl.create_default_context(cafile=cafile) if server.startswith("https") else None
    request = urllib.request.Request(
        server.rstrip("/") + "/api/v1/agent/reports",
        data=json.dumps(report).encode(),
        headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
            return json.loads(response.read())
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode(errors="replace")[:300]
        raise ReportError(f"central service returned {exc.code}: {detail}") from exc
    except urllib.error.URLError as exc:
        hint = ""
        if isinstance(exc.reason, ssl.SSLCertVerificationError):
            hint = " (self-signed certificate? pass --cafile results/tls/cert.pem from central)"
        raise ReportError(f"cannot reach central service at {server}: {exc.reason}{hint}") from exc
