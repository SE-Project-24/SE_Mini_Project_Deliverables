"""Collect alerts from analysed sessions for the dashboard (FR-10).

Each session directory under the results root holds an analysis.json written by
the analysis step (#13). Alerts keep their source and agent labels.
"""

from pathlib import Path

from pps_analysis.session_analysis import RESULT_FILE, load_result
from pps_contracts.alerts import Alert


def collect_alerts(
    results_root: Path,
    agent_id: str | None = None,
    session_id: str | None = None,
    source: str | None = None,
    limit: int = 200,
) -> list[Alert]:
    """Return alerts newest first, optionally filtered by agent, session or source."""
    root = Path(results_root)
    if not root.is_dir():
        return []
    session_ids = [session_id] if session_id else [p.parent.name for p in root.glob(f"*/{RESULT_FILE}")]

    alerts = []
    for sid in session_ids:
        result = load_result(root, sid)
        if result is None:
            continue
        alerts.extend(
            a for a in result.alerts
            if (agent_id is None or a.agent_id == agent_id) and (source is None or a.source == source)
        )
    alerts.sort(key=lambda a: a.time, reverse=True)
    return alerts[:limit]
