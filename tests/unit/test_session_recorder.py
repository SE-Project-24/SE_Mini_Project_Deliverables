"""FR-04/FR-05: timing, isolation and lifecycle checks with an independent reader."""

from datetime import timedelta
from unittest.mock import patch

import pytest
from scapy.utils import RawPcapNgReader

from pps_agent.recorder import SessionRecorder


def read_frames(path):
    with RawPcapNgReader(str(path)) as reader:
        return list(reader)


def test_monotonic_submillisecond_timing_survives_wall_clock_step(tmp_path):
    epoch = 1_700_000_000_123_456_789
    with (
        patch("pps_agent.recorder.time.perf_counter_ns", side_effect=[100, 500100, 1000100, 2000100]),
        patch("pps_agent.recorder.time.time_ns", return_value=epoch) as wall,
    ):
        recorder = SessionRecorder("eth0", tmp_path)
        first = recorder.write_frame(b"a" * 61)
        wall.return_value = epoch - 60_000_000_000
        second = recorder.write_frame(b"b" * 62)
        session = recorder.stop()
        wall.assert_called_once()
    records = read_frames(session.file_path)
    assert [data for data, _ in records] == [b"a" * 61, b"b" * 62]
    actual = [(meta.tshigh << 32) | meta.tslow for _, meta in records]
    assert actual == [first, second] == [epoch + 500000, epoch + 1000000]
    assert all(meta.tsresol == 1_000_000_000 for _, meta in records)
    assert all(meta.ifname == b"eth0" for _, meta in records)
    assert session.stop_time - session.start_time == timedelta(milliseconds=2)


def test_sessions_are_separate_and_stop_is_idempotent(tmp_path):
    first = SessionRecorder("eth0", tmp_path)
    second = SessionRecorder("wlan0", tmp_path, link_type=105)
    first.write_frame(b"first")
    second.write_frame(b"second")
    session = first.stop()
    stopped = session.stop_time
    assert first.stop() is session
    assert session.stop_time == stopped
    with pytest.raises(RuntimeError, match="stopped"):
        first.write_frame(b"late")
    second.write_frame(b"still active")
    second.stop()
    assert first.session.id != second.session.id
    assert first.session.file_path != second.session.file_path
    assert [data for data, _ in read_frames(session.file_path)] == [b"first"]
    records = read_frames(second.session.file_path)
    assert [data for data, _ in records] == [b"second", b"still active"]
    assert all(meta.linktype == 105 for _, meta in records)
    assert len(list(tmp_path.glob("*/*.pcapng"))) == 2


def test_empty_session_and_exception_cleanup(tmp_path):
    with (
        pytest.raises(ValueError, match="adapter failed"),
        SessionRecorder("eth0", tmp_path) as recorder,
    ):
        raise ValueError("adapter failed")
    assert recorder.session.stop_time is not None
    assert read_frames(recorder.session.file_path) == []


def test_truncation_preserves_original_wire_length_and_padding(tmp_path):
    with SessionRecorder("eth0", tmp_path, snaplen=61) as recorder:
        recorder.write_frame(bytes(range(100)), original_length=120)
        # Complete flushed blocks are readable even before stop.
        records = read_frames(recorder.session.file_path)
    assert records[0][0] == bytes(range(61))
    assert records[0][1].wirelen == 120


@pytest.mark.parametrize(
    "options", [{"link_type": -1}, {"link_type": 65536}, {"snaplen": 0}, {"snaplen": 2**32}]
)
def test_invalid_settings_do_not_create_files(tmp_path, options):
    with pytest.raises(ValueError):
        SessionRecorder("eth0", tmp_path, **options)
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("length", [2, -1, 2**32])
def test_invalid_wire_length_does_not_corrupt_capture(tmp_path, length):
    with SessionRecorder("eth0", tmp_path) as recorder:
        with pytest.raises(ValueError, match="original_length"):
            recorder.write_frame(b"abc", original_length=length)
        recorder.write_frame(b"valid")
    assert [data for data, _ in read_frames(recorder.session.file_path)] == [b"valid"]
