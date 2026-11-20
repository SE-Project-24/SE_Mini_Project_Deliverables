
"""FR-01 platform capability, capture lifecycle, and recording tests."""

import subprocess
from types import SimpleNamespace
from uuid import uuid4

import pytest
import scapy.libs
from scapy.all import Dot11, Ether, PcapNgReader, RadioTap

from pps_agent.recorder import SessionRecorder
from pps_capture import wifi


@pytest.mark.parametrize(
    "mode,supported,ready",
    [
        ("monitor", True, True),
        ("managed", True, False),
        ("managed", False, False),
    ],
)
def test_linux_capabilities(monkeypatch, mode, supported, ready):
    monkeypatch.setattr(wifi.platform, "system", lambda: "Linux")
    calls = []

    def run(args, **kw):
        calls.append(args)
        text = (
            f"Interface wlan0\n\twiphy 2\n\ttype {mode}\n"
            if args[1] == "dev"
            else "Supported interface modes:\n\t * managed\n"
            + ("\t * monitor\n" if supported else "")
        )
        return SimpleNamespace(returncode=0, stdout=text, stderr="")

    monkeypatch.setattr(wifi.subprocess, "run", run)

    result = wifi.monitor_capability("wlan0")

    assert (result["supported"], result["ready"]) == (supported, ready)
    assert calls[1] == ["iw", "phy", "phy2", "info"]


@pytest.mark.parametrize(
    "error",
    [
        FileNotFoundError(),
        subprocess.TimeoutExpired("iw", 5),
    ],
)
def test_linux_missing_tools_and_timeout(monkeypatch, error):
    monkeypatch.setattr(wifi.platform, "system", lambda: "Linux")

    def fail(*args, **kwargs):
        raise error

    monkeypatch.setattr(wifi.subprocess, "run", fail)

    assert not wifi.monitor_capability("wlan0")["ready"]


@pytest.mark.parametrize(
    "npcap,supported",
    [
        (False, False),
        (True, False),
        (True, True),
    ],
)
def test_windows_support(monkeypatch, npcap, supported):
    monkeypatch.setattr(wifi.platform, "system", lambda: "Windows")
    monkeypatch.setattr(wifi.conf, "use_npcap", npcap)
    monkeypatch.setattr(wifi, "_windows_rfmon", lambda interface: supported)

    assert wifi.monitor_capability("Wi-Fi")["ready"] == (npcap and supported)


def test_windows_socket_requests_monitor_mode(monkeypatch):
    monkeypatch.setattr(wifi.platform, "system", lambda: "Windows")

    calls = []
    sock = SimpleNamespace(LL=RadioTap)

    monkeypatch.setattr(
        wifi.conf,
        "L2listen",
        lambda **kw: calls.append(kw) or sock,
    )

    assert wifi.WiFiAdapter._open_socket("Wi-Fi", False) is sock
    assert calls == [
        {"iface": "Wi-Fi", "promisc": False, "monitor": True}
    ]


def test_reject_ethernet_socket_and_close(monkeypatch):
    monkeypatch.setattr(wifi.platform, "system", lambda: "Windows")

    closed = []

    monkeypatch.setattr(
        wifi.conf,
        "L2listen",
        lambda **kw: SimpleNamespace(
            LL=Ether,
            close=lambda: closed.append(True),
        ),
    )

    with pytest.raises(wifi.CaptureStartError, match="802.11"):
        wifi.WiFiAdapter._open_socket("Wi-Fi", False)

    assert closed


def test_unsupported_capture_does_not_open_socket(monkeypatch):
    monkeypatch.setattr(
        wifi,
        "monitor_capability",
        lambda iface: {"ready": False, "message": "unsupported"},
    )

    adapter = wifi.WiFiAdapter(lambda *args: None)

    with pytest.raises(wifi.MonitorModeError, match="unsupported"):
        adapter.start(uuid4(), "wlan0", {})


def test_radiotap_and_bare_dot11_roundtrip(tmp_path):
    recorder = SessionRecorder("mon0", tmp_path, link_type=127)

    adapter = wifi.WiFiAdapter(
        lambda sid, frame, length: recorder.write_frame(
            frame, original_length=length
        )
    )

    for packet in [
        RadioTap() / Dot11(type=0, subtype=8),
        Dot11(type=0, subtype=8),
        Ether(),
    ]:
        adapter._deliver(recorder.session.id, packet)

    session = recorder.stop()

    with PcapNgReader(str(session.file_path)) as reader:
        packets = list(reader)

    assert len(packets) == 2
    assert all(
        packet.haslayer(RadioTap) and packet.haslayer(Dot11)
        for packet in packets
    )


@pytest.mark.parametrize("status", [1, 0, -1])
def test_npcap_probe_releases_handle(monkeypatch, status):
    import ctypes
    from unittest.mock import Mock

    handle = object()
    query = Mock(return_value=status)

    library = SimpleNamespace(pcap_can_set_rfmon=query)

    api = SimpleNamespace(
        pcap_create=Mock(return_value=handle),
        pcap_t=ctypes.c_void_p,
        pcap_close=Mock(),
        _lib=library,
    )

    # Patch the actual Scapy library attribute used by
    # `from scapy.libs import winpcapy` in wifi._windows_rfmon.
    monkeypatch.setattr(scapy.libs, "winpcapy", api, raising=False)

    monkeypatch.setattr(
        wifi,
        "resolve_iface",
        lambda iface: SimpleNamespace(network_name="device"),
    )

    if status < 0:
        with pytest.raises(OSError):
            wifi._windows_rfmon("Wi-Fi")
    else:
        assert wifi._windows_rfmon("Wi-Fi") == (status == 1)

    api.pcap_close.assert_called_once_with(handle)


def test_wifi_lifecycle(monkeypatch):
    from pps_capture import ethernet

    monkeypatch.setattr(
        wifi,
        "monitor_capability",
        lambda iface: {"ready": True},
    )
    monkeypatch.setattr(
        ethernet,
        "list_interfaces",
        lambda: ["mon0"],
    )

    closed = []
    socket = SimpleNamespace(close=lambda: closed.append(True))

    class Sniffer:
        running = False

        def __init__(self, **kwargs):
            self.kwargs = kwargs

        def start(self):
            self.running = True
            self.kwargs["prn"](RadioTap() / Dot11())

        def stop(self):
            self.running = False

    monkeypatch.setattr(ethernet, "AsyncSniffer", Sniffer)

    monkeypatch.setattr(
        wifi.WiFiAdapter,
        "_open_socket",
        staticmethod(lambda *args: socket),
    )

    delivered = []
    adapter = wifi.WiFiAdapter(lambda *args: delivered.append(args))

    sid = uuid4()

    adapter.start(sid, "mon0", {})

    assert delivered[0][0] == sid

    adapter.stop(sid)

    assert closed
    assert not adapter._active
