"""Import an existing PCAP/PCAPNG file as a completed session (FR-06, SAD A-02).

The upload is validated, stored in the agent's own results directory (encrypted
when a passphrase is configured, SEC-REQ-01) and analysed exactly like a finished
live capture, so both paths share one pipeline.
"""

from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from pps_agent.analysis import analyze_completed_session
from pps_agent.encryption import open_capture_writer
from pps_agent.session import Session
from pps_agent.session_store import SessionStore
from pps_analysis.session_analysis import AnalysisResult, analyze_capture

ALLOWED_SUFFIXES = (".pcap", ".pcapng")
IMPORT_INTERFACE = "import"

PCAP_MAGICS = (
    bytes.fromhex("d4c3b2a1"),
    bytes.fromhex("a1b2c3d4"),
    bytes.fromhex("4d3cb2a1"),
    bytes.fromhex("a1b23c4d"),
)
PCAPNG_MAGIC = bytes.fromhex("0a0d0d0a")


class InvalidCaptureFileError(ValueError):
    """The file is not an acceptable PCAP/PCAPNG capture."""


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
    valid = (
        magic == PCAPNG_MAGIC
        if path.suffix.lower() == ".pcapng"
        else magic in PCAP_MAGICS
    )
    if not valid:
        raise InvalidCaptureFileError(
            f"{path.name} is not a valid {path.suffix.lower()} capture"
        )


def import_pcap(
    source: Path,
    agent_id: str,
    results_root: Path,
    analyze=analyze_capture,
    session_store: SessionStore | None = None,
) -> tuple[Session, AnalysisResult]:
    """Validate, store and analyse an imported capture."""
    source = Path(source)
    validate_capture_file(source)

    session_id = uuid4()
    session_dir = Path(results_root) / str(session_id)
    session_dir.mkdir(parents=True)
    capture, writer = open_capture_writer(session_dir, f"capture{source.suffix.lower()}")

    with source.open("rb") as original, writer:
        while chunk := original.read(1024 * 1024):
            writer.write(chunk)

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

    return session, analyze_completed_session(
        session, agent_id, results_root, analyze
    )
