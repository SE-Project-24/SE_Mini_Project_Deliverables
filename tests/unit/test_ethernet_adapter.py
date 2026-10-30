"""Unit tests for the Ethernet capture adapter (issue #10, FR-03). No real capture needed."""

import os
from typing import ClassVar
from uuid import uuid4

import pytest

from pps_capture import CaptureAdapter, CapturePermissionError, CaptureStartError, ethernet
from pps_capture.ethernet import EthernetAdapter, list_interfaces


class FakeSocket:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True


class FakeSniffer:
    instances: ClassVar[list] = []

    def __init__(self, opened_socket, prn, store):
        self.socket = opened_socket
        self.prn = prn
        self.running = False
        FakeSniffer.instances.append(self)

    def start(self):
        self.running = True

    def stop(self):
        self.running = False


FRAME = b"\xff" * 60


class FakePacket:
    wirelen = 1514

    def __bytes__(self):
        return FRAME


@pytest.fixture
def opened(monkeypatch):
    """Patch scapy: two interfaces, a recording L2listen and a fake sniffer."""
    calls = []
    sock = FakeSocket()

    def l2listen(**kwargs):
        calls.append(kwargs)
        return sock

    FakeSniffer.instances = []
    monkeypatch.setattr(ethernet, "get_if_list", lambda: ["wlan0", "eth0", "eth0"])
    monkeypatch.setattr(ethernet.conf, "L2listen", l2listen, raising=False)
    monkeypatch.setattr(ethernet, "AsyncSniffer", FakeSniffer)
    return calls, sock


def test_adapter_implements_the_capture_contract():
    adapter = EthernetAdapter(lambda *args: None)

    assert isinstance(adapter, CaptureAdapter)
    assert adapter.capabilities()["modes"] == ("ethernet",)
    assert adapter.capabilities()["link_types"] == (1,)


def test_lists_available_interfaces_sorted_and_unique(opened):
    assert list_interfaces() == ["eth0", "wlan0"]


def test_start_opens_the_interface_in_promiscuous_mode(opened):
    calls, _ = opened
    EthernetAdapter(lambda *args: None).start(uuid4(), "eth0", {"promiscuous": True})

    assert calls[0]["iface"] == "eth0"
    assert calls[0]["promisc"] is True
    assert FakeSniffer.instances[0].running


def test_promiscuous_defaults_on_and_can_be_disabled(opened):
    calls, _ = opened
    adapter = EthernetAdapter(lambda *args: None)
    adapter.start(uuid4(), "eth0", {})
    adapter.start(uuid4(), "wlan0", {"promiscuous": False})

    assert [c["promisc"] for c in calls] == [True, False]


def test_captured_frames_reach_the_sink_with_wire_length(opened):
    received = []
    session_id = uuid4()
    adapter = EthernetAdapter(lambda *args: received.append(args))
    adapter.start(session_id, "eth0", {})

    FakeSniffer.instances[0].prn(FakePacket())

    assert received == [(session_id, FRAME, 1514)]


def test_stop_halts_the_sniffer_and_releases_the_socket(opened):
    _, sock = opened
    session_id = uuid4()
    adapter = EthernetAdapter(lambda *args: None)
    adapter.start(session_id, "eth0", {})

    adapter.stop(session_id)

    assert not FakeSniffer.instances[0].running
    assert sock.closed
    with pytest.raises(KeyError, match="No running capture session"):
        adapter.stop(session_id)


def test_unknown_interface_and_options_are_rejected(opened):
    adapter = EthernetAdapter(lambda *args: None)

    with pytest.raises(ValueError, match="Unknown network interface"):
        adapter.start(uuid4(), "nope0", {})
    with pytest.raises(ValueError, match="Unsupported capture options"):
        adapter.start(uuid4(), "eth0", {"filter": "; rm -rf /"})


def test_same_session_cannot_start_twice(opened):
    adapter = EthernetAdapter(lambda *args: None)
    session_id = uuid4()
    adapter.start(session_id, "eth0", {})

    with pytest.raises(ValueError, match="already capturing"):
        adapter.start(session_id, "eth0", {})


def test_missing_privileges_give_a_clear_error(monkeypatch, opened):
    def deny(**kwargs):
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(ethernet.conf, "L2listen", deny, raising=False)

    with pytest.raises(CapturePermissionError, match="CAP_NET_RAW") as info:
        EthernetAdapter(lambda *args: None).start(uuid4(), "eth0", {})

    assert "eth0" in str(info.value)
    assert FakeSniffer.instances == []


def test_other_open_failures_are_reported_as_start_errors(monkeypatch, opened):
    def broken(**kwargs):
        raise OSError(19, "No such device")

    monkeypatch.setattr(ethernet.conf, "L2listen", broken, raising=False)

    with pytest.raises(CaptureStartError, match="Could not open eth0"):
        EthernetAdapter(lambda *args: None).start(uuid4(), "eth0", {})


def test_socket_is_closed_if_the_sniffer_cannot_start(monkeypatch, opened):
    _, sock = opened

    class Broken(FakeSniffer):
        def start(self):
            raise RuntimeError("boom")

    monkeypatch.setattr(ethernet, "AsyncSniffer", Broken)

    with pytest.raises(RuntimeError, match="boom"):
        EthernetAdapter(lambda *args: None).start(uuid4(), "eth0", {})

    assert sock.closed


@pytest.mark.skipif(
    not hasattr(os, "geteuid") or os.geteuid() == 0, reason="needs an unprivileged Linux user"
)
def test_real_unprivileged_start_fails_with_a_clear_error():
    interface = next((n for n in list_interfaces() if n == "lo"), None)
    if interface is None:
        pytest.skip("no loopback interface")

    with pytest.raises(CapturePermissionError, match="Not permitted to capture on lo"):
        EthernetAdapter(lambda *args: None).start(uuid4(), interface, {"promiscuous": True})


def test_api_returns_403_with_the_privilege_message(tmp_path):
    from pps_agent.session_store import SessionStore
    from pps_central.app import create_app
    from tests.auth_helpers import authenticated_client

    class DeniedManager:
        def start(self, interface, mode="ethernet"):
            raise CapturePermissionError(f"Not permitted to capture on {interface}")

    app = create_app(
        session_store=SessionStore(tmp_path / "sessions.db"), results_root=tmp_path
    )
    app.state.capture_manager = DeniedManager()

    response = authenticated_client(app).post("/api/v1/captures", json={"interface": "eth0"})

    assert response.status_code == 403
    assert "Not permitted to capture on eth0" in response.json()["detail"]
