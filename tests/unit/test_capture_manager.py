from uuid import UUID, uuid4

import pytest

from pps_agent.at_rest import decrypted_temp_file
from pps_capture import CapturePermissionError
from pps_central import capture_manager as cm


class FakeRecorder:
    def __init__(self, interface, results_root):
        self.session = type(
            "Session",
            (),
            {
                "id": uuid4(),
                "interface": interface,
                "status": "created",
                "packet_count": 0,
                "byte_count": 0,
                "to_dict": lambda s: {
                    "id": str(s.id),
                    "interface": s.interface,
                    "status": s.status,
                },
            },
        )()
        self.stopped = False

    def write_frame(self, frame, original_length=None):
        return len(frame)

    def stop(self):
        self.stopped = True
        self.session.status = "completed"
        return self.session


class FakeAdapter:
    """Stands in for a capture adapter so no raw socket is opened."""

    def __init__(self, sink):
        self.sink = sink
        self.active = set()

    def start(self, session_id, interface_id, options):
        self.active.add(session_id)

    def stop(self, session_id):
        self.active.remove(session_id)


class FakeStore:
    def __init__(self):
        self.saved = []

    def save(self, session):
        self.saved.append((str(session.id), session.status))


@pytest.fixture
def manager_setup(monkeypatch, tmp_path):
    monkeypatch.setattr(cm, "list_interfaces", lambda: ["eth0", "wlan0"])
    monkeypatch.setattr(cm, "SessionRecorder", FakeRecorder)
    monkeypatch.setattr(cm, "EthernetAdapter", FakeAdapter)

    store = FakeStore()
    manager = cm.CaptureManager(store, tmp_path)
    return manager, store


def test_two_interfaces_capture_independently(manager_setup):
    manager, store = manager_setup

    first = manager.start("eth0")
    second = manager.start("wlan0")

    assert first["status"] == "running"
    assert second["status"] == "running"
    assert first["id"] != second["id"]

    statuses = {item["name"]: item["status"] for item in manager.interfaces()}
    assert statuses == {"eth0": "running", "wlan0": "running"}

    stopped = manager.stop(first["id"])
    assert stopped["status"] == "completed"

    statuses = {item["name"]: item["status"] for item in manager.interfaces()}
    assert statuses == {"eth0": "stopped", "wlan0": "running"}
    assert any(sid == second["id"] for sid, _ in store.saved)


def test_duplicate_capture_on_same_interface_is_rejected(manager_setup):
    manager, _ = manager_setup
    manager.start("eth0")

    with pytest.raises(ValueError, match="already running"):
        manager.start("eth0")


def test_unknown_interface_is_rejected(manager_setup):
    manager, _ = manager_setup

    with pytest.raises(ValueError, match="Unknown network interface"):
        manager.start("not-a-real-interface")


def test_unknown_session_cannot_be_stopped(manager_setup):
    manager, _ = manager_setup

    with pytest.raises(KeyError, match="No running capture session"):
        manager.stop(str(uuid4()))


def test_frames_from_the_adapter_reach_the_session_recorder(manager_setup):
    manager, _ = manager_setup
    session = manager.start("eth0")
    recorder = manager._active[session["id"]]["recorder"]

    manager._adapter.sink(UUID(session["id"]), b"x" * 60, 60)

    assert recorder.session.packet_count == 1
    assert recorder.session.byte_count == 60


def test_permission_error_on_start_cleans_up_and_propagates(manager_setup):
    manager, store = manager_setup

    def deny(session_id, interface_id, options):
        raise CapturePermissionError("Not permitted to capture on eth0")

    manager._adapter.start = deny

    with pytest.raises(CapturePermissionError, match="Not permitted"):
        manager.start("eth0")

    assert manager.interfaces()[0]["status"] == "stopped"
    assert store.saved == []


def test_wifi_mode_records_radiotap_and_stops_correct_adapter(
    manager_setup, monkeypatch
):
    from scapy.all import Dot11, PcapNgReader, RadioTap

    from pps_agent.recorder import SessionRecorder

    manager, _ = manager_setup
    monkeypatch.setattr(cm, "SessionRecorder", SessionRecorder)
    manager._wifi_adapter = FakeAdapter(manager._record_frame)

    session = manager.start("wlan0", "wifi")
    packet = RadioTap() / Dot11(type=0, subtype=8)

    manager._wifi_adapter.sink(
        UUID(session["id"]),
        bytes(packet),
        len(packet),
    )

    stopped = manager.stop(session["id"])

    with decrypted_temp_file(stopped["file_path"]) as readable_capture:
        with PcapNgReader(str(readable_capture)) as capture:
            recorded = list(capture)

    assert len(recorded) == 1
    assert recorded[0].haslayer(RadioTap)
    assert not manager._wifi_adapter.active
    assert not manager._adapter.active


def test_invalid_capture_mode_is_rejected(manager_setup):
    manager, _ = manager_setup

    with pytest.raises(ValueError, match="mode"):
        manager.start("wlan0", "invalid")