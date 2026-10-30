# BLE advertisement capture (FR-02, issue #28)

Click **Scan BLE (5 seconds)** on the signed-in dashboard to see nearby device
addresses, advertised names, RSSI, and last-seen UTC timestamps. The authenticated
`POST /api/v1/ble/scans` endpoint accepts `{"duration":5}` (greater than zero,
maximum 30 seconds). Concurrent dashboard scans are rejected with 409 within
one server process. Deploy a single worker for this local hardware control.

CLI:

```bash
pps-agent ble --duration 5 --results-root results
```

Linux uses Bleak's BlueZ/D-Bus backend: enable the Bluetooth service and adapter,
and grant the user permission to scan through the system bus. Windows uses
Bleak's native WinRT Bluetooth backend: enable Bluetooth, install a compatible
adapter driver, and allow Bluetooth access under host privacy settings. Npcap
is not involved in BLE capture. A missing/powered-off/denied adapter returns a
clear failure rather than an apparently successful empty scan.

Active scanning receives advertisements and scan-response updates exposed by
the host. Names can arrive after the initial advertisement; PPS records every
callback and retains a previously received name in the device summary.

Artifacts live under `results/ble/<scan-id>/`:

- `observations.jsonl`: timestamped BLE address, name, RSSI, transmit power,
  service UUIDs, manufacturer data and service data (bytes encoded as hex).
- `scan.json`: status, start/end times, observation count and device summary;
  failures and interrupted scans are recorded explicitly.

These are **OS-decoded BLE observations**, not raw over-the-air PDUs. BlueZ and
WinRT can merge advertisements with scan responses and deduplicate reports;
PPS cannot guarantee a callback for every RF packet or identify each PDU's
original type/channel. Observation counts are not raw packet counts. Full raw
packet capture requires additional platform-specific HCI/sniffer acquisition
and remains outside this implementation; review this limitation against the
literal packet wording of FR-02 before closing the issue.

BLE artifacts are stored separately from network capture sessions, never sent
to Zeek, and never assigned fabricated IP addresses. Addresses may be private or
randomized; no vendor identity or cross-interface match is inferred. BLE results
remain visible until another scan or page reload; saved JSON artifacts persist
on disk. BLE artifact retention is manual in this first implementation.

Tests simulate initial advertisements and later scan-response data, backend
failure, empty scans, duration validation and authenticated API access. Windows
CI runs these tests too. Live RF reception still requires a hardware smoke test
on each target host.

Reference: [Bleak scanner API](https://bleak.readthedocs.io/en/stable/api/scanner.html).
