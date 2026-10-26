# Zeek Setup

PPS uses [Zeek](https://zeek.org) to turn capture files into structured logs (SRS FR-07, SAD A-05/A-06). The runner in `src/pps_analysis/zeek_runner.py` works with either of the two setups below and picks one automatically: native `zeek` if it is on `PATH`, otherwise Docker.

Pinned version: **Zeek 9.0.0** (Docker image `zeek/zeek:9.0.0`).

## Option A: Docker (recommended on Windows and Mac)

1. Install [Docker Desktop](https://www.docker.com/products/docker-desktop/) and start it.
2. Pull the image once (about 1 GB):

   ```bash
   docker pull zeek/zeek:9.0.0
   docker run --rm zeek/zeek:9.0.0 zeek --version
   ```

The runner mounts the capture read-only and runs the container with networking disabled.

## Option B: Native install (Linux or WSL Ubuntu)

Zeek publishes packages through the openSUSE Build Service. For Ubuntu 24.04:

```bash
echo 'deb http://download.opensuse.org/repositories/security:/zeek/xUbuntu_24.04/ /' | sudo tee /etc/apt/sources.list.d/security:zeek.list
curl -fsSL https://download.opensuse.org/repositories/security:zeek/xUbuntu_24.04/Release.key | gpg --dearmor | sudo tee /etc/apt/trusted.gpg.d/security_zeek.gpg > /dev/null
sudo apt update && sudo apt install zeek
export PATH=/opt/zeek/bin:$PATH
zeek --version
```

For other distributions, see the [Zeek install guide](https://docs.zeek.org/en/master/install.html).

## Running Zeek on a capture

```bash
python -m pps_analysis.zeek_runner tests/fixtures/http_dns.pcap
```

This prints each generated log with its first few entries. Useful options:

| Option / variable | Meaning |
|---|---|
| `--out DIR` | Keep the logs in `DIR` (default: a temporary directory) |
| `--mode native\|docker` | Skip auto-detection |
| `PPS_ZEEK_MODE` | Same as `--mode`, as an environment variable |
| `PPS_ZEEK_IMAGE` | Use a different Docker image tag |

Every run also loads Zeek's stock detection scripts for SQL injection and FTP/SSH brute forcing (`DEFAULT_SCRIPTS` in the runner); their findings appear in `notice.log` and become dashboard alerts.

Logs are written as JSON lines (`LogAscii::use_json=T`) so PPS can parse them directly. Checksum validation is disabled (`-C`) because captures from hosts with checksum offloading, and the synthetic fixtures, would otherwise be dropped.

## Sample captures

`tests/fixtures/` holds small synthetic PCAPs; see its [README](../tests/fixtures/README.md). Regenerate them with:

```bash
python scripts/make_fixtures.py
```

## Tests

Unit tests mock Zeek and always run. The integration tests run real Zeek and are opt-in:

```bash
PPS_RUN_ZEEK_TESTS=1 pytest tests/integration/test_zeek_fixtures.py     # bash
$env:PPS_RUN_ZEEK_TESTS=1; pytest tests/integration/test_zeek_fixtures.py  # PowerShell
```

## Custom LAN detections (FR-08, issue #21)

Every default run loads the packaged `arp-spoof.zeek` and `evil-twin.zeek`
policies in native and Docker modes. Findings use the existing `notice.log` →
session alerts → dashboard path, with source `zeek`.

- `PPS::ARP_Binding_Conflict`: a sender IPv4 address is claimed by a different MAC
  within 60 seconds of its previous observation. Requests and replies contribute;
  zero-address probes are ignored. The notice includes both MACs and the IP.
  Repeated identical claims do not generate new conflicts. The window is a Zeek
  redefinable constant, `PPS::arp_window`.
- `PPS::Unexpected_BSSID`: a beacon or probe response advertises a configured SSID
  from a BSSID outside its approved set. One notice per unexpected SSID/BSSID pair
  per capture retains the packet timestamp. Multiple approved BSSIDs are supported.

Configure AP detection with an operator-maintained JSON file, for example:

```json
{"PES-Campus": ["02:aa:00:00:00:01"]}
```

```bash
export PPS_AP_ALLOWLIST=/absolute/path/to/ap_allowlist.json
python -m pps_analysis.zeek_runner tests/fixtures/evil_twin_beacons.pcap --out /tmp/pps-ap-demo
# Or pass --ap-allowlist /absolute/path/to/ap_allowlist.json for a single CLI run.
```

The environment variable also applies to completed-session analysis on the agent.
Do not use the synthetic fixture allowlist for a real deployment. **Without an
allowlist, AP detection is inactive**; unknown SSIDs are outside the configured
policy. No first-seen AP is automatically trusted. Invalid policy files fail the
analysis explicitly rather than silently disabling detection.

Zeek's native ARP events supply ARP evidence. For Wi-Fi, Scapy streams management
frames from the original PCAP/PCAPNG (including Radiotap) into
`pps-ap-evidence.zeek` in the output directory. This generated handler passes
packet times and byte-preserving, hex-escaped SSID/BSSID observations to the
packaged Zeek policy; **Zeek performs the allowlist decision and emits notices**.
The sidecar is generated locally, not loaded from the capture as executable text.
Docker mounts the packaged policies read-only; generated evidence is under `/out`.
The capture is read a second time when an AP allowlist is configured, and the
sidecar grows with the number of matching management frames.

These notices indicate suspected behavior: legitimate ARP failover or an outdated
AP allowlist can trigger them. They do not establish that an attack occurred.

TC-04/TC-05 integration tests verify attack notices, evidence and timestamps,
benign repeated ARP/probes/expired bindings, approved APs and unknown SSIDs:

```bash
PPS_RUN_ZEEK_TESTS=1 pytest tests/integration/test_zeek_fixtures.py
```
