"""Encryption at rest for stored captures (SEC-REQ-01, STC-01). Zeek is replaced by fake runners."""

import io
import zipfile
from pathlib import Path

import pytest

from pps_agent.encryption import (
    MAGIC,
    EncryptedWriter,
    decrypt_file,
    get_passphrase,
    open_capture_writer,
    readable_capture,
)
from pps_agent.importer import import_pcap
from pps_agent.recorder import SessionRecorder
from pps_analysis.session_analysis import AnalysisError, AnalysisStatus, analyze_capture
from pps_analysis.traffic import load_session_traffic
from pps_analysis.zeek_runner import ZeekResult
from pps_central.export import build_session_archive

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
PASSPHRASE = "correct horse battery staple"
PCAPNG_MAGIC = bytes.fromhex("0a0d0d0a")


@pytest.fixture
def encrypted(monkeypatch):
    monkeypatch.setenv("PPS_ENCRYPTION_PASSPHRASE", PASSPHRASE)


def test_round_trip_over_several_chunks(tmp_path):
    chunks = [b"first", b"x" * 70000, b"last"]
    with EncryptedWriter(tmp_path / "c.enc", PASSPHRASE) as writer:
        for chunk in chunks:
            writer.write(chunk)
        writer.write(b"")  # empty writes are ignored
    stored = (tmp_path / "c.enc").read_bytes()
    assert stored.startswith(MAGIC) and b"first" not in stored

    decrypt_file(tmp_path / "c.enc", tmp_path / "plain", PASSPHRASE)
    assert (tmp_path / "plain").read_bytes() == b"".join(chunks)


def test_wrong_passphrase_and_tampering_are_rejected(tmp_path):
    with EncryptedWriter(tmp_path / "c.enc", PASSPHRASE) as writer:
        writer.write(b"secret capture")
    with pytest.raises(ValueError, match="wrong passphrase"):
        decrypt_file(tmp_path / "c.enc", tmp_path / "out", "not the passphrase")

    data = bytearray((tmp_path / "c.enc").read_bytes())
    data[-1] ^= 1
    (tmp_path / "c.enc").write_bytes(bytes(data))
    with pytest.raises(ValueError, match="wrong passphrase or modified"):
        decrypt_file(tmp_path / "c.enc", tmp_path / "out", PASSPHRASE)


def test_plain_file_is_not_mistaken_for_an_encrypted_one(tmp_path):
    (tmp_path / "c.enc").write_bytes(b"not encrypted at all")
    with pytest.raises(ValueError, match="not a PPS encrypted file"):
        decrypt_file(tmp_path / "c.enc", tmp_path / "out", PASSPHRASE)


def test_writer_refuses_misuse(tmp_path):
    writer = EncryptedWriter(tmp_path / "c.enc", PASSPHRASE)
    with pytest.raises(TypeError):
        writer.write("text")
    writer.close()
    writer.close()  # closing twice is safe
    with pytest.raises(ValueError, match="closed"):
        writer.write(b"late")


def test_reading_an_encrypted_capture_needs_the_passphrase(tmp_path):
    with pytest.raises(RuntimeError, match="PPS_ENCRYPTION_PASSPHRASE"):
        get_passphrase()


def test_captures_stay_plain_without_a_passphrase(tmp_path):
    path, writer = open_capture_writer(tmp_path, "capture.pcap")
    with writer:
        writer.write(b"data")
    assert path.name == "capture.pcap" and path.read_bytes() == b"data"
    with readable_capture(path) as plain:
        assert plain == path


def test_live_recording_is_encrypted_at_rest(encrypted, tmp_path):
    with SessionRecorder("eth0", tmp_path) as recorder:
        recorder.write_frame(b"\xff" * 60)
    stored = recorder.session.file_path
    assert stored.name == "capture.pcapng.enc"
    assert not stored.read_bytes().startswith(PCAPNG_MAGIC)

    with readable_capture(stored) as plain:
        assert plain.read_bytes().startswith(PCAPNG_MAGIC)
    assert not plain.exists()  # the decrypted copy is removed after use


def test_imported_capture_is_encrypted_and_analysed_decrypted(encrypted, tmp_path):
    seen = {}

    def analyze(pcap, session_id, agent_id, results_root):
        with readable_capture(pcap) as plain:
            seen["head"] = plain.read_bytes()[:4]

    session, _ = import_pcap(FIXTURES / "http_dns.pcap", "local", tmp_path, analyze=analyze)
    assert session.file_path.name == "capture.pcap.enc"
    assert session.file_path.read_bytes() != (FIXTURES / "http_dns.pcap").read_bytes()
    assert seen["head"] == (FIXTURES / "http_dns.pcap").read_bytes()[:4]


def test_zeek_reads_a_temporary_decrypted_copy(encrypted, tmp_path):
    session, _ = import_pcap(FIXTURES / "http_dns.pcap", "local", tmp_path, analyze=lambda *a: None)
    given = {}

    def runner(pcap, out_dir):
        given["path"] = pcap
        given["head"] = Path(pcap).read_bytes()[:4]
        out_dir.mkdir(parents=True, exist_ok=True)
        return ZeekResult(0, out_dir, {}, "")

    result = analyze_capture(session.file_path, str(session.id), "local", tmp_path, runner=runner)
    assert result.status == AnalysisStatus.SUCCEEDED
    assert given["head"] == (FIXTURES / "http_dns.pcap").read_bytes()[:4]
    assert not Path(given["path"]).exists()


def test_encrypted_capture_without_passphrase_fails_clearly(encrypted, tmp_path, monkeypatch):
    session, _ = import_pcap(FIXTURES / "http_dns.pcap", "local", tmp_path, analyze=lambda *a: None)
    monkeypatch.delenv("PPS_ENCRYPTION_PASSPHRASE")
    result = analyze_capture(session.file_path, str(session.id), "local", tmp_path,
                             runner=lambda *a: pytest.fail("Zeek must not run"))
    assert result.status == AnalysisStatus.FAILED
    assert result.error == AnalysisError.CAPTURE_UNREADABLE


def test_traffic_view_and_export_handle_encrypted_captures(encrypted, tmp_path, monkeypatch):
    session, _ = import_pcap(FIXTURES / "http_dns.pcap", "local", tmp_path, analyze=lambda *a: None)
    sid = str(session.id)
    assert load_session_traffic(tmp_path, sid)  # read through a decrypted copy

    archive = build_session_archive(tmp_path, sid, {}, "admin", 0.0)
    names = zipfile.ZipFile(io.BytesIO(archive)).namelist()
    assert f"{sid}/capture.pcap.enc" in names  # exported as stored, still encrypted

    monkeypatch.delenv("PPS_ENCRYPTION_PASSPHRASE")
    assert load_session_traffic(tmp_path, sid) == []  # locked without the passphrase
