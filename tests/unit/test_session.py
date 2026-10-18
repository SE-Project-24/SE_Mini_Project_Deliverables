"""Tests for the minimal agent session model (issue #5)."""

from dataclasses import is_dataclass
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from pps_agent.session import Session


def test_running_session_retains_metadata_without_stop_time(tmp_path):
    session_id = uuid4()
    started = datetime.now(UTC)
    capture_path = tmp_path / "capture.pcapng"

    session = Session(
        id=session_id, interface="eth0", start_time=started, file_path=capture_path
    )

    assert is_dataclass(session)
    assert session.id == session_id
    assert session.interface == "eth0"
    assert session.start_time == started
    assert session.file_path == capture_path
    assert session.stop_time is None
    assert not capture_path.exists()


def test_session_can_record_capture_end(tmp_path):
    started = datetime.now(UTC)
    session = Session(uuid4(), "wlan0", started, tmp_path / "capture.pcapng")
    stopped = started + timedelta(seconds=5)

    session.stop_time = stopped

    assert session.stop_time == stopped
