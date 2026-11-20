"""Live-session frame sink (FR-04/FR-05), independent of acquisition hardware.

The PCAPNG is encrypted at rest when a passphrase is configured (SEC-REQ-01).
"""

import struct
import time
from datetime import UTC, datetime
from pathlib import Path
from threading import Lock
from typing import Self
from uuid import uuid4

from pps_agent.encryption import open_capture_writer
from pps_agent.session import Session


def _block(kind: int, body: bytes) -> bytes:
    length = len(body) + 12
    return struct.pack("<II", kind, length) + body + struct.pack("<I", length)


def _option(code: int, value: bytes) -> bytes:
    return struct.pack("<HH", code, len(value)) + value + b"\0" * (-len(value) % 4)


class SessionRecorder:
    """Own one PCAPNG and its session from start through stop.

    Adapters call ``write_frame`` at receipt of each raw link-layer frame.
    UTC is sampled once at start; subsequent event times use only monotonic
    elapsed nanoseconds. With a passphrase configured, blocks are written
    through an AES-256-GCM writer instead of a plain file.
    """

    def __init__(
        self,
        interface: str,
        results_root: Path,
        *,
        link_type: int = 1,
        snaplen: int = 262144,
    ) -> None:
        if not 0 <= link_type <= 65535:
            raise ValueError("link_type must fit an unsigned 16-bit integer")
        if not 1 <= snaplen <= 0xFFFFFFFF:
            raise ValueError("snaplen must be a positive unsigned 32-bit integer")

        name = interface.encode("utf-8")
        if not name or len(name) > 65535:
            raise ValueError("interface must have 1 to 65535 UTF-8 bytes")
        if time.get_clock_info("perf_counter").resolution > 0.001:
            raise RuntimeError("perf_counter clock resolution exceeds 1 ms")

        self._lock = Lock()
        self._snaplen = snaplen
        self._origin_mono = time.perf_counter_ns()
        self._origin_utc = time.time_ns()
        self._last_elapsed = 0

        session_id = uuid4()
        directory = Path(results_root) / str(session_id)
        directory.mkdir(parents=True, exist_ok=False)

        path, self._file = open_capture_writer(directory, "capture.pcapng")
        self.session = Session(
            session_id,
            interface,
            self._datetime(self._origin_utc),
            path,
        )

        try:
            self._file.write(
                _block(
                    0x0A0D0D0A,
                    struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1),
                )
            )
            options = _option(2, name) + _option(9, b"\x09") + _option(0, b"")
            self._file.write(
                _block(1, struct.pack("<HHI", link_type, 0, snaplen) + options)
            )
            self._file.flush()
        except BaseException:
            self._file.close()
            raise

    @staticmethod
    def _datetime(timestamp_ns: int) -> datetime:
        seconds, nanos = divmod(timestamp_ns, 1_000_000_000)
        return datetime.fromtimestamp(seconds, UTC).replace(
            microsecond=nanos // 1000
        )

    def write_frame(
        self,
        frame: bytes,
        *,
        original_length: int | None = None,
    ) -> int:
        """Encrypt and record one frame; return its epoch timestamp in ns."""
        with self._lock:
            if self._file.closed:
                raise RuntimeError("session is stopped")

            elapsed = time.perf_counter_ns() - self._origin_mono
            wire_length = len(frame) if original_length is None else original_length

            if not len(frame) <= wire_length <= 0xFFFFFFFF:
                raise ValueError(
                    "original_length must fit uint32 and cover the captured frame"
                )
            if elapsed < self._last_elapsed:
                raise RuntimeError("monotonic clock moved backwards")

            timestamp = self._origin_utc + elapsed
            captured = frame[: self._snaplen]

            body = (
                struct.pack(
                    "<IIIII",
                    0,
                    timestamp >> 32,
                    timestamp & 0xFFFFFFFF,
                    len(captured),
                    wire_length,
                )
                + captured
                + b"\0" * (-len(captured) % 4)
            )

            self._file.write(_block(6, body))
            self._file.flush()
            self._last_elapsed = elapsed
            return timestamp

    def stop(self) -> Session:
        """Close encrypted capture before marking the session completed."""
        with self._lock:
            if self.session.stop_time is None:
                elapsed = max(
                    self._last_elapsed,
                    time.perf_counter_ns() - self._origin_mono,
                )
                self._file.close()
                self.session.stop_time = self._datetime(
                    self._origin_utc + elapsed
                )
            return self.session

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.stop()
