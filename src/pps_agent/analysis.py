"""Agent hook that sends each completed session to analysis (SAD A-01 scheduling, FR-07)."""

from pathlib import Path

from pps_agent.session import Session
from pps_analysis.session_analysis import AnalysisResult, analyze_capture


class SessionNotCompletedError(ValueError):
    """Analysis runs only on closed captures (SAD 6.1 analysis-worker contract)."""


def analyze_completed_session(
    session: Session, agent_id: str, results_root: Path, analyze=analyze_capture
) -> AnalysisResult:
    if session.stop_time is None:
        raise SessionNotCompletedError(f"session {session.id} is still capturing")
    return analyze(session.file_path, str(session.id), agent_id, results_root)
