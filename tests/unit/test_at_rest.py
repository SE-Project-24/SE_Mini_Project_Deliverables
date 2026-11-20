"""AES-256-GCM at-rest artifact protection tests."""

import pytest

from pps_agent.at_rest import decrypt_bytes, encrypt_file, read_text


def test_encrypt_file_removes_plaintext_and_round_trips(tmp_path, monkeypatch):
    monkeypatch.setenv("PPS_AT_REST_KEY", "11" * 32)
    source = tmp_path / "capture.pcapng"
    source.write_bytes(b"sensitive packet data")

    encrypted = encrypt_file(source)

    assert encrypted == tmp_path / "capture.pcapng.enc"
    assert encrypted.is_file()
    assert not source.exists()
    assert b"sensitive packet data" not in encrypted.read_bytes()
    assert decrypt_bytes(encrypted) == b"sensitive packet data"


def test_encrypted_artifact_requires_key(tmp_path, monkeypatch):
    monkeypatch.setenv("PPS_AT_REST_KEY", "22" * 32)
    source = tmp_path / "notice.log"
    source.write_text("secret alert", encoding="utf-8")
    encrypted = encrypt_file(source)

    monkeypatch.delenv("PPS_AT_REST_KEY")
    with pytest.raises(RuntimeError, match="PPS_AT_REST_KEY"):
        decrypt_bytes(encrypted)


def test_encrypted_text_is_readable_with_key(tmp_path, monkeypatch):
    monkeypatch.setenv("PPS_AT_REST_KEY", "33" * 32)
    source = tmp_path / "conn.log"
    source.write_text("{\"uid\":\"x\"}", encoding="utf-8")
    encrypted = encrypt_file(source)
    assert read_text(encrypted) == "{\"uid\":\"x\"}"


def test_encrypt_session_artifacts_protects_capture_and_zeek_logs(tmp_path, monkeypatch):
    from pps_agent.at_rest import encrypt_session_artifacts

    monkeypatch.setenv("PPS_AT_REST_KEY", "44" * 32)
    session_dir = tmp_path / "session-1"
    zeek_dir = session_dir / "zeek"
    zeek_dir.mkdir(parents=True)
    capture = session_dir / "capture.pcapng"
    log = zeek_dir / "conn.log"
    capture.write_bytes(b"packet bytes")
    log.write_text('{"uid":"private"}', encoding="utf-8")

    encrypted = encrypt_session_artifacts(session_dir)

    assert {p.name for p in encrypted} == {"capture.pcapng.enc", "conn.log.enc"}
    assert not capture.exists() and not log.exists()
    assert decrypt_bytes(session_dir / "capture.pcapng.enc") == b"packet bytes"
    assert decrypt_bytes(zeek_dir / "conn.log.enc") == b'{"uid":"private"}'
