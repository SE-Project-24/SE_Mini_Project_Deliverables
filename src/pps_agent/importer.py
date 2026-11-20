"""Import an existing PCAP/PCAPNG file as a completed session (FR-06, SAD A-02).

The upload is validated, copied into the agent's own results directory and then
analysed exactly like a finished live capture, so both paths share one pipeline.
"""

import os
import shutil
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from pps_agent.analysis import analyze_completed_session
from pps_agent.at_rest import encrypt_session_artifacts, encryption_key
from pps_agent.session import Session
from pps_agent.session_store import SessionStore
from pps_analysis.session_analysis import AnalysisResult, analyze_capture

ALLOWED_SUFFIXES = (".pcap", ".pcapng")
IMPORT_INTERFACE = "import"

# Leading magic numbers: classic pcap (both byte orders, micro/nanosecond) and pcapng.
PCAP_MAGICS = (
    bytes.fromhex("d4c3b2a1"), bytes.fromhex("a1b2c3d4"),
    bytes.fromhex("4d3cb2a1"), bytes.fromhex("a1b23c4d"),
)
PCAPNG_MAGIC = bytes.fromhex("0a0d0d0a")


class InvalidCaptureFileError(ValueError):
    """The file is not an acceptable .pcap/.pcapng capture."""


def validate_capture_file(path: Path) -> None:
    path = Path(path)
    if path.suffix.lower() not in ALLOWED_SUFFIXES:
        raise InvalidCaptureFileError(
            f"unsupported file type '{path.suffix}': only .pcap and .pcapng files are accepted"
        )
    if not path.is_file():
        raise InvalidCaptureFileError(f"file not found: {path}")
    with path.open("rb") as handle:
        magic = handle.read(4)
    valid = (magic == PCAPNG_MAGIC) if path.suffix.lower() == ".pcapng" else (magic in PCAP_MAGICS)
    if not valid:
        raise InvalidCaptureFileError(f"{path.name} is not a valid {path.suffix.lower()} capture")


def import_pcap(
    source: Path,
    agent_id: str,
    results_root: Path,
    analyze=analyze_capture,
    session_store: SessionStore | None = None,
) -> tuple[Session, AnalysisResult]:
    """Create a completed session from ``source`` and run it through analysis."""
    source = Path(source)
    if os.environ.get("PPS_REQUIRE_AT_REST_ENCRYPTION", "0") == "1":
        encryption_key()  # Fail before copying sensitive data if the key is missing.
    validate_capture_file(source)

    session_id = uuid4()
    session_dir = Path(results_root) / str(session_id)
    session_dir.mkdir(parents=True)
    capture = session_dir / f"capture{source.suffix.lower()}"
    shutil.copyfile(source, capture)

    now = datetime.now(UTC)
    session = Session(
        id=session_id,
        interface=IMPORT_INTERFACE,
        start_time=now,
        file_path=capture,
        stop_time=now,
        agent_id=agent_id,
    )

    if session_store is not None:
        session_store.save(session, agent_id=agent_id)
    else:
        store = SessionStore(Path(results_root) / "sessions.db")
        try:
            store.save(session, agent_id=agent_id)
        finally:
            store.close()

    result = analyze_completed_session(session, agent_id, results_root, analyze)
    encrypt_session_artifacts(session_dir)
    encrypted_capture = session.file_path.with_name(session.file_path.name + ".enc")
    if encrypted_capture.is_file():
        session.file_path = encrypted_capture
        if session_store is not None:
            session_store.save(session, agent_id=agent_id)
        else:
            store = SessionStore(Path(results_root) / "sessions.db")
            try:
                store.save(session, agent_id=agent_id)
            finally:
                store.close()
    return session, result
