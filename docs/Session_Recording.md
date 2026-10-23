# Session recording (issue #11, FR-04 / FR-05)

`pps_agent.recorder.SessionRecorder` is the live-frame storage boundary. Capture
adapters supply raw link-layer bytes to `write_frame` at receipt. Acquisition is
owned by the concrete adapters; the current adapter contract has no concrete
live implementation yet.

```python
from pathlib import Path
from pps_agent.recorder import SessionRecorder

with SessionRecorder("eth0", Path("results"), link_type=1) as recorder:
    recorder.write_frame(frame_bytes)  # call from the adapter's frame callback
session = recorder.session
# session.stop_time is now set; session.file_path can enter completed-session analysis.
```

Each instance creates `results/<session UUID>/capture.pcapng` exclusively. It writes
one section, one interface description (explicit link type and nanosecond timestamp
resolution), and enhanced packet blocks with original and captured lengths. Stop
closes the file before marking the session complete; repeated stops are harmless.
A context manager also stops on exceptions. Writes and stop share a lock. Complete
blocks are flushed after each frame; this is not an fsync or power-loss guarantee.
The file is plaintext, as in the current import pipeline; encrypted artifact storage
remains a separate architecture requirement.

At start, the recorder samples UTC and a local monotonic clock. Frame timestamps
are that UTC origin plus monotonic elapsed nanoseconds, so later wall-clock changes
do not reorder frames. The platform's `perf_counter` clock (monotonic, high resolution) must report resolution <=1 ms.
Tests use known 0.5 ms increments and a backwards UTC step, then check exact encoded
times through Scapy's independent PCAPNG reader. This validates local timestamp
calculation and serialization, not hardware arrival latency, UTC clock accuracy,
or cross-agent synchronization (SAD OI-03). An adapter's callback scheduling delay
must be measured separately for an end-to-end 1 ms accuracy claim.

Run `pytest tests/unit/test_session_recorder.py` for automated evidence related to
TC-02. For the manual Wireshark check, record real adapter frames, stop, and open
`session.file_path` in Wireshark; check frame bytes, link type and timestamps. Empty
sessions are valid header-only PCAPNG files. Wireshark GUI validation requires a
host with Wireshark installed.

Format reference: [PCAPNG block definitions](https://www.ietf.org/archive/id/draft-tuexen-opsawg-pcapng-05.html#name-block-definition).

## Ethernet capture (issue #10, FR-03)

`pps_capture.EthernetAdapter` is the first concrete `CaptureAdapter`. It opens the
chosen interface in promiscuous mode and passes each raw Ethernet frame (link type 1)
to a sink callback; `CaptureManager` uses the sink to feed a `SessionRecorder`.
`pps_capture.list_interfaces()` lists the host's interfaces. The socket is opened
synchronously in `start`, so missing raw-socket privileges raise
`CapturePermissionError` (HTTP 403 from `POST /api/v1/captures`) instead of failing
silently. Grant privileges with root, `CAP_NET_RAW` (Linux) or Administrator plus
Npcap (Windows).
