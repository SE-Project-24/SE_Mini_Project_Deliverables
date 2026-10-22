"""Unit tests for PCAP/PCAPNG import (issue #9). Zeek is replaced by a fake analyzer."""

from pathlib import Path

import pytest

from pps_agent.cli import main
from pps_agent.importer import InvalidCaptureFileError, import_pcap, validate_capture_file
from pps_analysis.session_analysis import AnalysisStatus

FIXTURE = Path(__file__).parent.parent / "fixtures" / "http_dns.pcap"
PCAPNG_HEADER = bytes.fromhex("0a0d0d0a") + b"\x00" * 28


def fake_analyze(pcap, session_id, agent_id, results_root):
    from datetime import UTC, datetime

    from pps_analysis.session_analysis import AnalysisResult

    return AnalysisResult(session_id, agent_id, AnalysisStatus.SUCCEEDED, datetime.now(UTC))


def test_pcap_and_pcapng_are_accepted(tmp_path):
    ng = tmp_path / "x.pcapng"
    ng.write_bytes(PCAPNG_HEADER)
    validate_capture_file(FIXTURE)
    validate_capture_file(ng)


@pytest.mark.parametrize("name", ["notes.txt", "capture.zip", "capture", "capture.pcap.exe"])
def test_other_extensions_are_rejected_with_clear_error(tmp_path, name):
    bad = tmp_path / name
    bad.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
    with pytest.raises(InvalidCaptureFileError, match="only .pcap and .pcapng"):
        validate_capture_file(bad)


def test_renamed_non_capture_file_is_rejected(tmp_path):
    fake = tmp_path / "fake.pcap"
    fake.write_text("hello")
    with pytest.raises(InvalidCaptureFileError, match="not a valid .pcap"):
        validate_capture_file(fake)


def test_pcapng_extension_requires_pcapng_magic(tmp_path):
    fake = tmp_path / "fake.pcapng"
    fake.write_bytes(FIXTURE.read_bytes())
    with pytest.raises(InvalidCaptureFileError, match="not a valid .pcapng"):
        validate_capture_file(fake)


def test_missing_file_is_rejected(tmp_path):
    with pytest.raises(InvalidCaptureFileError, match="not found"):
        validate_capture_file(tmp_path / "gone.pcap")


def test_import_creates_completed_session_and_runs_analysis(tmp_path):
    calls = []

    def analyze(pcap, session_id, agent_id, results_root):
        calls.append((pcap, session_id, agent_id))
        return fake_analyze(pcap, session_id, agent_id, results_root)

    session, result = import_pcap(FIXTURE, "agent-1", tmp_path, analyze)

    assert session.interface == "import"
    assert session.stop_time is not None
    assert session.file_path == tmp_path / str(session.id) / "capture.pcap"
    assert session.file_path.read_bytes() == FIXTURE.read_bytes()
    assert calls == [(session.file_path, str(session.id), "agent-1")]
    assert result.status is AnalysisStatus.SUCCEEDED

    # Verify session is persisted in store
    from pps_agent.session_store import SessionStore

    with SessionStore(tmp_path / "sessions.db") as store:
        persisted = store.get(session.id)
        assert persisted is not None
        assert persisted.id == session.id
        assert persisted.agent_id == "agent-1"



def test_rejected_file_creates_no_session(tmp_path):
    bad = tmp_path / "a.txt"
    bad.write_text("x")
    results = tmp_path / "results"
    with pytest.raises(InvalidCaptureFileError):
        import_pcap(bad, "agent-1", results, fake_analyze)
    assert not results.exists()


def test_cli_import_rejects_bad_file(tmp_path, capsys):
    bad = tmp_path / "a.txt"
    bad.write_text("x")
    assert main(["import", str(bad), "--results-root", str(tmp_path / "r")]) == 2
    assert "only .pcap and .pcapng" in capsys.readouterr().err

def test_tc02_imported_capture_is_saved_as_pcapng(tmp_path):
    """Test Plan ID: TC-02 — preserve PCAPNG format during import."""
    source = tmp_path / "source.pcapng"
    source.write_bytes(PCAPNG_HEADER)

    results = tmp_path / "results"
    session, result = import_pcap(
        source, "agent-1", results, fake_analyze
    )

    assert session.file_path.name == "capture.pcapng"
    assert session.file_path.read_bytes() == PCAPNG_HEADER
    assert session.stop_time is not None
    assert result.status is AnalysisStatus.SUCCEEDED