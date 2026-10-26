"""Unit tests for the Zeek runner (issue #6). Zeek itself is mocked here."""

import subprocess
from pathlib import Path

import pytest

from pps_analysis import zeek_runner
from pps_analysis.zeek_runner import (
    ZeekUnavailableError,
    build_command,
    collect_logs,
    detect_mode,
    run_zeek,
)

FIXTURE = Path(__file__).parent.parent / "fixtures" / "http_dns.pcap"


def test_native_command_reads_pcap_with_json_logs(tmp_path):
    cmd = build_command(FIXTURE, tmp_path, "native")
    assert cmd == ["zeek", "-r", str(FIXTURE.resolve()), "-C", "LogAscii::use_json=T",
                   *zeek_runner.DEFAULT_SCRIPTS]


def test_extra_scripts_are_loaded_after_options(tmp_path):
    cmd = build_command(FIXTURE, tmp_path, "native", scripts=("base/x", "pps/arp"))
    assert cmd[-2:] == ["base/x", "pps/arp"]


def test_docker_command_mounts_pcap_read_only_without_network(tmp_path):
    cmd = build_command(FIXTURE, tmp_path, "docker")
    assert cmd[:5] == ["docker", "run", "--rm", "--network", "none"]
    assert f"{FIXTURE.resolve().parent}:/pcap:ro" in cmd
    assert f"{tmp_path.resolve()}:/out" in cmd
    assert cmd[cmd.index(zeek_runner.DOCKER_IMAGE) + 1 :] == [
        "zeek", "-r", "/pcap/http_dns.pcap", "-C", "LogAscii::use_json=T",
        *[f"/pps-scripts/{Path(s).name}" if Path(s).is_absolute() else s
          for s in zeek_runner.DEFAULT_SCRIPTS],
    ]


def test_unknown_mode_is_rejected(tmp_path):
    with pytest.raises(ValueError):
        build_command(FIXTURE, tmp_path, "ssh")


@pytest.mark.parametrize(
    ("installed", "expected"),
    [({"zeek", "docker"}, "native"), ({"docker"}, "docker")],
)
def test_detect_mode_prefers_native_zeek(monkeypatch, installed, expected):
    monkeypatch.delenv("PPS_ZEEK_MODE", raising=False)
    monkeypatch.setattr(zeek_runner.shutil, "which", lambda tool: tool if tool in installed else None)
    assert detect_mode() == expected


def test_detect_mode_without_zeek_or_docker(monkeypatch):
    monkeypatch.delenv("PPS_ZEEK_MODE", raising=False)
    monkeypatch.setattr(zeek_runner.shutil, "which", lambda tool: None)
    with pytest.raises(ZeekUnavailableError):
        detect_mode()


def test_detect_mode_env_override(monkeypatch):
    monkeypatch.setenv("PPS_ZEEK_MODE", "docker")
    assert detect_mode() == "docker"
    monkeypatch.setenv("PPS_ZEEK_MODE", "bogus")
    with pytest.raises(ValueError):
        detect_mode()


def test_collect_logs_finds_only_log_files(tmp_path):
    (tmp_path / "conn.log").write_text("{}\n")
    (tmp_path / "dns.log").write_text("{}\n")
    (tmp_path / "notes.txt").write_text("ignore me")
    assert collect_logs(tmp_path) == {"conn": tmp_path / "conn.log", "dns": tmp_path / "dns.log"}


def test_run_zeek_returns_logs_and_status(monkeypatch, tmp_path):
    def fake_run(cmd, cwd, **kwargs):
        (Path(cwd) / "conn.log").write_text('{"proto":"tcp"}\n')
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(zeek_runner.subprocess, "run", fake_run)
    result = run_zeek(FIXTURE, tmp_path / "out", mode="native")
    assert result.ok
    assert list(result.logs) == ["conn"]


def test_run_zeek_reports_failure(monkeypatch, tmp_path):
    monkeypatch.setattr(
        zeek_runner.subprocess, "run",
        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, "", "fatal error"),
    )
    result = run_zeek(FIXTURE, tmp_path, mode="native")
    assert not result.ok
    assert result.stderr == "fatal error"


def test_run_zeek_missing_pcap(tmp_path):
    with pytest.raises(FileNotFoundError):
        run_zeek(tmp_path / "missing.pcap", tmp_path, mode="native")


def test_cli_prints_logs(monkeypatch, tmp_path, capsys):
    def fake_run(cmd, cwd, **kwargs):
        (Path(cwd) / "dns.log").write_text('{"query":"example.com"}\n')
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(zeek_runner.subprocess, "run", fake_run)
    assert zeek_runner.main([str(FIXTURE), "--out", str(tmp_path), "--mode", "native"]) == 0
    out = capsys.readouterr().out
    assert "== dns.log (1 entries) ==" in out
    assert "example.com" in out


def test_cli_reports_zeek_failure(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(
        zeek_runner.subprocess, "run",
        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, "", "boom"),
    )
    assert zeek_runner.main([str(FIXTURE), "--out", str(tmp_path), "--mode", "native"]) == 1
    assert "boom" in capsys.readouterr().err


def test_cli_reports_missing_file(tmp_path, capsys):
    assert zeek_runner.main([str(tmp_path / "nope.pcap"), "--mode", "native"]) == 2
    assert "error" in capsys.readouterr().err
