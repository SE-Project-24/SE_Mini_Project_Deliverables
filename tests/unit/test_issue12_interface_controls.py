from uuid import uuid4

from pps_agent.session_store import SessionStore
from pps_central.app import create_app
from tests.unit.auth_helpers import authenticated_client


class FakeCaptureManager:
    """Safe fake backend for dashboard API tests."""

    def __init__(self, store):
        self.store = store
        self.active = {}

    def interfaces(self):
        return [
            {
                "name": name,
                "status": "running" if name in self.active else "stopped",
                "session_id": self.active.get(name),
            }
            for name in ("eth0", "wlan0")
        ]

    def start(self, interface, mode="ethernet"):
        if interface not in ("eth0", "wlan0"):
            raise ValueError(f"Unknown network interface: {interface}")
        if interface in self.active:
            raise ValueError(f"Capture is already running on {interface}")

        session_id = str(uuid4())
        self.active[interface] = session_id
        return {
            "id": session_id,
            "interface": interface,
            "status": "running",
        }

    def stop(self, session_id):
        for interface, active_id in list(self.active.items()):
            if active_id == session_id:
                del self.active[interface]
                return {
                    "id": session_id,
                    "interface": interface,
                    "status": "completed",
                }
        raise KeyError(f"No running capture session: {session_id}")


def make_client(tmp_path):
    store = SessionStore(tmp_path / "sessions.db")
    app = create_app(session_store=store)
    app.state.capture_manager = FakeCaptureManager(store)
    return authenticated_client(app)


def test_interfaces_endpoint_reports_individual_status(tmp_path):
    client = make_client(tmp_path)

    response = client.get("/api/v1/interfaces")

    assert response.status_code == 200
    assert response.json() == [
        {"name": "eth0", "status": "stopped", "session_id": None},
        {"name": "wlan0", "status": "stopped", "session_id": None},
    ]


def test_two_interfaces_can_run_and_stop_independently(tmp_path):
    client = make_client(tmp_path)

    first = client.post("/api/v1/captures", json={"interface": "eth0"})
    second = client.post("/api/v1/captures", json={"interface": "wlan0"})

    assert first.status_code == 200
    assert second.status_code == 200
    first_id = first.json()["id"]
    second_id = second.json()["id"]
    assert first_id != second_id

    interfaces = client.get("/api/v1/interfaces").json()
    assert all(item["status"] == "running" for item in interfaces)

    stopped = client.post(f"/api/v1/captures/{first_id}/stop")
    assert stopped.status_code == 200
    assert stopped.json()["status"] == "completed"

    interfaces = client.get("/api/v1/interfaces").json()
    statuses = {item["name"]: item["status"] for item in interfaces}
    assert statuses == {"eth0": "stopped", "wlan0": "running"}

    stopped_second = client.post(f"/api/v1/captures/{second_id}/stop")
    assert stopped_second.status_code == 200

    interfaces = client.get("/api/v1/interfaces").json()
    assert all(item["status"] == "stopped" for item in interfaces)


def test_start_rejects_unknown_interface(tmp_path):
    client = make_client(tmp_path)

    response = client.post(
        "/api/v1/captures",
        json={"interface": "not-a-real-interface"},
    )

    assert response.status_code == 400


def test_stopping_unknown_session_returns_not_found(tmp_path):
    client = make_client(tmp_path)

    response = client.post(f"/api/v1/captures/{uuid4()}/stop")

    assert response.status_code == 404


def test_dashboard_contains_capture_controls(tmp_path):
    client = make_client(tmp_path)

    response = client.get("/")

    assert response.status_code == 200
    assert "Start Capture" in response.text
    assert "Stop Capture" in response.text
    assert "/api/v1/interfaces" in response.text


