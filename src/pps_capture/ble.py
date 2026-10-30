"""Host BLE advertisement acquisition, separate from IP capture (FR-02).

Bleak exposes OS-decoded advertisement/scan-response updates, not raw RF PDUs.
"""

import asyncio
import json
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from bleak import BleakScanner
from bleak.exc import BleakError


class BLECaptureError(RuntimeError):
    """Host Bluetooth scanning is unavailable or failed."""


async def scan_ble(results_root: Path, duration: float = 5, scanner_factory=None) -> dict:
    """Run a bounded active scan and persist every delivered OS observation.

    Subsequent callbacks retain scan-response updates (including late names).
    The backend may merge or deduplicate advertisements. No fabricated IP
    addresses, raw-packet counts, MAC vendor identity or PCAPs are produced.
    """
    if not 0 < duration <= 30:
        raise ValueError("BLE scan duration must be greater than 0 and at most 30 seconds")
    scan_id = str(uuid4())
    directory = Path(results_root) / "ble" / scan_id
    directory.mkdir(parents=True)
    devices = {}
    count = 0
    started = datetime.now(UTC).isoformat()
    status, detail = "running", ""
    with (directory / "observations.jsonl").open("w", encoding="utf-8") as output:
        def observed(device, advertisement):
            nonlocal count
            # BlueZ reports "public"/"random"; other backends omit it, so it stays unknown.
            props = (getattr(device, "details", None) or {}).get("props") or {}
            record = {
                "schema_version": 1, "protocol": "BLE", "address": device.address,
                "address_type": props.get("AddressType"),
                "time": datetime.now(UTC).isoformat(), "local_name": advertisement.local_name,
                "rssi": advertisement.rssi, "tx_power": advertisement.tx_power,
                "manufacturer_data": {str(k): bytes(v).hex() for k, v in advertisement.manufacturer_data.items()},
                "service_data": {k: bytes(v).hex() for k, v in advertisement.service_data.items()},
                "service_uuids": list(advertisement.service_uuids),
            }
            output.write(json.dumps(record, ensure_ascii=True) + "\n")
            output.flush()
            previous = devices.get(device.address)
            # Some callbacks omit a name seen in an earlier scan response.
            summary = dict(record)
            if previous and summary["local_name"] is None:
                summary["local_name"] = previous["local_name"]
            devices[device.address] = summary
            count += 1

        try:
            async with (scanner_factory or BleakScanner)(detection_callback=observed, scanning_mode="active"):
                await asyncio.sleep(duration)
            status = "succeeded"
        except (BleakError, OSError) as exc:
            status, detail = "failed", str(exc)
            raise BLECaptureError(
                f"BLE scan failed: {exc}. Enable Bluetooth and check host permissions; "
                "Linux requires BlueZ/D-Bus, Windows requires a supported Bluetooth adapter."
            ) from exc
        except BaseException:
            status, detail = "cancelled", "Scan interrupted"
            raise
        finally:
            result = {"id": scan_id, "protocol": "BLE", "status": status,
                      "started_at": started, "finished_at": datetime.now(UTC).isoformat(),
                      "observation_count": count, "devices": list(devices.values()), "detail": detail}
            (directory / "scan.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result
