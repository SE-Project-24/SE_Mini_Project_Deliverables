# Pocket Packet Sniffer (PPS)

A network capture and analysis tool. Lightweight agents capture Wi-Fi, BLE and Ethernet traffic (or import PCAP files), analyse it with Zeek and a statistical anomaly detector, and report to one central web dashboard.

Requirements and design: [SRS](docs/SRS.md) · [Architecture & Design](docs/Software_Architecture_and_Design_Specification.md) · [Test Plan](docs/Test_Plan.md) · [Traceability](docs/Test_Traceability.md)

## Repository layout

Packages follow SAD section 6.1:

| Folder | Package | Components |
|---|---|---|
| `src/pps_contracts/` | `pps-contracts` | Shared versioned schemas |
| `src/pps_central/` | `pps-central` | Central API, auth, agent registry, ingestion, audit (C-02 to C-06) and the dashboard page (C-01) |
| `src/pps_agent/` | `pps-agent` | Agent coordinator, sessions, reporting (A-01, A-02, A-04, A-08 to A-10) |
| `src/pps_capture/` | `pps-capture` | Capture adapters (A-03) |
| `src/pps_analysis/` | `pps-analysis` | Zeek runner, custom scripts, anomaly engine (A-05 to A-07) |
| `tests/` | | `unit/`, `integration/`, `system/`, named by Test Plan ID |

## Setup

Requires Python 3.11+.

```bash
python -m venv .venv
# Windows:   .venv\Scripts\activate
# Linux/Mac: source .venv/bin/activate
pip install -e ".[dev]"
```

## Zeek

Analysis needs Zeek, either via Docker or a native install. See [docs/Zeek_Setup.md](docs/Zeek_Setup.md).

```bash
python -m pps_analysis.zeek_runner tests/fixtures/http_dns.pcap
```

## Run

```bash
pps-central            # dashboard at https://127.0.0.1:8000, health at /api/v1/health
pps-agent status       # agent information
```

The central service binds to `127.0.0.1` by default. Set `PPS_MGMT_HOST` / `PPS_MGMT_PORT` to change the management address.

**HTTPS is on by default** (SEC-REQ-02, TLS 1.2 or newer). On first start, `pps-central` creates a self-signed certificate in `results/tls/` (`cert.pem`, `key.pem`), so browsers show a warning you have to accept once. To use your own certificate, set `PPS_TLS_CERT` and `PPS_TLS_KEY`. Plain HTTP is only for local development: `PPS_ALLOW_HTTP=1 pps-central`.

## Registering an agent

An Admin registers each monitoring agent and receives its API key **once** (FR-18). Store it safely: only a hash is kept on the server.

```bash
# after logging in to the dashboard as an Admin (cookie in cookies.txt)
curl -b cookies.txt -X POST http://127.0.0.1:8000/api/v1/agents -H "Content-Type: application/json" -d '{"name": "laptop-akshat"}'
# -> {"agent": {...}, "api_key": "pps_<key-id>.<secret>"}
```

Agents authenticate with `Authorization: Bearer <api-key>`. Unknown, malformed or revoked keys get `401`. Admins revoke an agent with `POST /api/v1/agents/{agent_id}/revoke`.

## Monitoring several machines

Each monitoring machine runs the agent and reports to one central dashboard (FR-19). Only session metadata and alerts are sent; capture files stay on the agent.

```bash
# on each agent, after importing or capturing sessions
pps-agent report --server https://<central-host>:8000 --key pps_<key-id>.<secret> --cafile cert.pem
# or set PPS_SERVER / PPS_AGENT_KEY / PPS_CA_FILE, and add --interval 30 to keep reporting
# cert.pem is central's results/tls/cert.pem, copied to the agent so it can verify the server
```

The dashboard's **Agents** table shows each agent as online, offline or revoked, with its session and alert counts. Use the agent filter to see one agent's alerts and sessions, or all agents together. The central service labels data with the agent name from the API key, so an agent cannot report as another agent.

## Session recording

Live adapters can use `SessionRecorder` for monotonic frame timestamps and one
PCAPNG per session. See [usage and validation](docs/Session_Recording.md).

## Test and lint

```bash
pytest --cov
ruff check .
```

## How we work

1. Pick an issue in **Ready** on the [project board](https://github.com/orgs/SE-Project-24/projects/1) and move it to **In progress**.
2. Create a branch from an up-to-date `main`: `git switch -c feat/<issue#>-short-name`.
3. Commit, push, and open a pull request with `Closes #<issue#>` in the description.
4. A repo owner reviews and merges. Merging closes the issue and moves the card to **Done**.

Never push directly to `main`.

### Wi-Fi monitor capture

Use **Start Wi-Fi Monitor** in the dashboard, or send `mode: "wifi"` when starting
an API capture. Inspect an adapter with `pps-agent wifi INTERFACE`.
Linux uses an operator-configured monitor interface; Windows uses Npcap with raw
802.11 support and a compatible driver. See [Wi-Fi capture setup](docs/WiFi_Capture.md)
for privileges, hardware limits, and platform-specific instructions.

### Bluetooth LE capture

Use **Scan BLE (5 seconds)** in the dashboard or `pps-agent ble --duration 5`.
Linux BlueZ and Windows Bluetooth are supported through Bleak. Advertisement
and scan-response observations are saved separately from IP traffic; see
[BLE setup and capture limits](docs/BLE_Capture.md).

### Statistical anomaly detection

After Zeek, every analysed session is also checked for traffic spikes (FR-09). Packets are
counted per sending host and protocol in 10-second intervals; an interval more than 3
standard deviations above that host and protocol's previous 30 intervals raises a
`PPS::Traffic_Spike` alert with source `anomaly`, shown in the dashboard next to the Zeek
alerts. Tune it with `PPS_ANOMALY_BUCKET_SECONDS`, `PPS_ANOMALY_WINDOW` and
`PPS_ANOMALY_THRESHOLD`. Try it with `pps-agent import tests/fixtures/traffic_spike.pcap`.

### Probable cross-interface correlation

`GET /api/v1/correlations` suggests when one device appears on several
interfaces (for example Ethernet or Wi-Fi plus BLE). A pair is reported only when
both addresses resolve to the same recognised vendor (Scapy's bundled OUI
database) and their first/last-seen intervals overlap on the same agent. Every
match is labelled `probable` and lists its evidence; the original observations
are never merged. Randomised, multicast and BLE addresses not reported as
`public` have no vendor and never match. Cross-agent matches are not produced
until agent clock alignment is defined (SAD OI-03).
