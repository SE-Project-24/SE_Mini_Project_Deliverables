from uuid import uuid4

import pytest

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


class FakeSniffer:
    def __init__(self, iface, prn, store):
        self.iface = iface
        self.prn = prn
        self.running = False

    def start(self):
        self.running = True

    def stop(self):
        self.running = False


class FakeStore:
    def __init__(self):
        self.saved = []

    def save(self, session):
        self.saved.append((str(session.id), session.status))


@pytest.fixture
def manager_setup(monkeypatch, tmp_path):
    monkeypatch.setattr(cm, "get_if_list", lambda: ["eth0", "wlan0"])
    monkeypatch.setattr(cm, "SessionRecorder", FakeRecorder)
    monkeypatch.setattr(cm, "AsyncSniffer", FakeSniffer)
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
