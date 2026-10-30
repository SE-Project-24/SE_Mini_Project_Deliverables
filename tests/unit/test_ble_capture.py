"""FR-02: decoded host BLE observations stay separate from IP traffic."""

import asyncio
import json
from types import SimpleNamespace

import pytest
from bleak.exc import BleakError

from pps_capture.ble import BLECaptureError, scan_ble


class Scanner:
    stopped = False
    def __init__(self, detection_callback, scanning_mode):
        assert scanning_mode == "active"
        self.callback = detection_callback
    async def __aenter__(self):
        device = SimpleNamespace(address="AA:BB:CC:DD:EE:FF",
                                 details={"props": {"AddressType": "public"}})
        for name in [None, "Scan response name", None]:
            self.callback(device, SimpleNamespace(local_name=name, rssi=-45, tx_power=None,
                          manufacturer_data={76: b"\x00\xff"}, service_data={"abcd": b"\x01"},
                          service_uuids=["abcd"]))
        return self
    async def __aexit__(self, *args):
        type(self).stopped = True


def test_advertisements_and_late_scan_response_are_persisted(tmp_path):
    result = asyncio.run(scan_ble(tmp_path, 0.001, Scanner))
    assert result["status"] == "succeeded"
    assert result["observation_count"] == 3
    assert result["devices"][0]["local_name"] == "Scan response name"
    directory = tmp_path / "ble" / result["id"]
    records = [json.loads(line) for line in (directory / "observations.jsonl").read_text().splitlines()]
    assert [r["local_name"] for r in records] == [None, "Scan response name", None]
    assert records[0]["address_type"] == "public"
    assert records[0]["manufacturer_data"] == {"76": "00ff"}
    assert records[0]["service_data"] == {"abcd": "01"}
    assert all(r["protocol"] == "BLE" and "src_ip" not in r for r in records)
    assert not list(directory.glob("*.pcap*"))
    assert json.loads((directory / "scan.json").read_text()) == result
    assert Scanner.stopped


@pytest.mark.parametrize("duration", [0, -1, 31, float("nan"), float("inf")])
def test_invalid_duration_creates_no_capture(tmp_path, duration):
    with pytest.raises(ValueError):
        asyncio.run(scan_ble(tmp_path, duration, Scanner))
    assert not list(tmp_path.iterdir())


def test_missing_adapter_reports_failure_and_keeps_metadata(tmp_path):
    class Failed(Scanner):
        async def __aenter__(self):
            raise BleakError("Bluetooth unavailable")
    with pytest.raises(BLECaptureError, match="Enable Bluetooth"):
        asyncio.run(scan_ble(tmp_path, 0.001, Failed))
    metadata = json.loads(next(tmp_path.glob("ble/*/scan.json")).read_text())
    assert metadata["status"] == "failed"
    assert metadata["observation_count"] == 0


def test_empty_scan_is_valid(tmp_path):
    class Empty(Scanner):
        async def __aenter__(self):
            return self
    result = asyncio.run(scan_ble(tmp_path, 0.001, Empty))
    assert result["devices"] == []
    assert result["status"] == "succeeded"


def test_api_authentication_errors_and_retry(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient

    from pps_agent.session_store import SessionStore
    from pps_central.app import create_app
    from tests.auth_helpers import authenticated_client

    store = SessionStore(tmp_path / "sessions.db")
    app = create_app(session_store=store, results_root=tmp_path)
    assert TestClient(app).post("/api/v1/ble/scans", json={}).status_code == 401
    client = authenticated_client(app)
    assert client.post("/api/v1/ble/scans", json={"duration": -1}).status_code == 400
    async def scan(*args):
        return {"protocol": "BLE", "devices": []}
    monkeypatch.setattr("pps_central.app.scan_ble", scan)
    assert client.post("/api/v1/ble/scans", json={}).json()["protocol"] == "BLE"
    app.state.ble_scanning = True
    assert client.post("/api/v1/ble/scans", json={}).status_code == 409
    store.close()


def test_cancelled_scan_stops_and_records_interruption(tmp_path):
    class Interrupted(Scanner):
        async def __aenter__(self):
            raise asyncio.CancelledError
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(scan_ble(tmp_path, 0.001, Interrupted))
    metadata = json.loads(next(tmp_path.glob("ble/*/scan.json")).read_text())
    assert metadata["status"] == "cancelled"


def test_cli_outputs_ble_json(monkeypatch, tmp_path, capsys):
    from pps_agent.cli import main
    async def scan(root, duration):
        return {"protocol": "BLE", "devices": []}
    monkeypatch.setattr("pps_capture.ble.scan_ble", scan)
    assert main(["ble", "--duration", "1", "--results-root", str(tmp_path)]) == 0
    assert json.loads(capsys.readouterr().out)["protocol"] == "BLE"
