# Software Requirements Specification

## for Pocket Packet Sniffer

Version 1.4 approved

Prepared by Akshat Sharma, Aiman Nawab, Akshay V, Samhitha

PES University — Software Engineering Mini Project

26 September 2026

---

## Table of Contents

- Revision History
- 1. Introduction
  - 1.1 Purpose
  - 1.2 Document Conventions
  - 1.3 Intended Audience and Reading Suggestions
  - 1.4 Product Scope
  - 1.5 References
- 2. Overall Description
  - 2.1 Product Perspective
  - 2.2 Product Functions
  - 2.3 User Classes and Characteristics
  - 2.4 Operating Environment
  - 2.5 Design and Implementation Constraints
  - 2.6 User Documentation
  - 2.7 Assumptions and Dependencies
- 3. External Interface Requirements
  - 3.1 User Interfaces
  - 3.2 Hardware Interfaces
  - 3.3 Software Interfaces
  - 3.4 Communications Interfaces
- 4. System Features
  - 4.1 Multi-Interface & Offline Packet Capture
  - 4.2 Zeek-Based Analysis & Custom Detection Scripts
  - 4.3 Statistical Anomaly Detection
  - 4.4 Live Dashboard, Session Control & Alerting
  - 4.5 Filtering, Search and Export
  - 4.6 Device Inventory & Cross-Interface Correlation
  - 4.7 Distributed Multi-Agent Monitoring
  - 4.8 Authentication and Access Control
- 5. Other Nonfunctional Requirements
  - 5.1 Performance Requirements
  - 5.2 Safety Requirements
  - 5.3 Security Requirements
  - 5.4 Software Quality Attributes
  - 5.5 Business Rules
- 6. Other Requirements
- Appendix A: Glossary
- Appendix B: Analysis Models
- Appendix C: To Be Determined List
- Implementation Status

---

## Revision History

| Name | Date | Reason For Changes | Version |
|---|---|---|---|
| Akshat Sharma | 26-Sep-2026 | Initial draft | 0.1 |
| Akshat Sharma | 27-Sep-2026 | Dropped the hardware angle, moved to a pure-software multi-agent design | 1.0 |
| Samhitha | 27-Sep-2026 | Reviewed non-functional requirements to improve measurability and testability| 1.1 |
| Akshat Sharma | 28-Sep-2026 | Synced title version with this table; checked cross-document consistency against Test Plan and Architecture spec | 1.2 |
| Akshat Sharma | 19-Nov-2026 | Final update after Sprints 1 to 3: closed the Appendix C items, added an implementation status note pointing to the Deviations log and System Validation Report. Requirement text unchanged | 1.3 |
| Akshat Sharma | 20-Nov-2026 | Added the use case diagram in standard UML notation (Appendix B.1); the Mermaid version is kept as a text copy of the same model | 1.4 |

---

## 1. Introduction

### 1.1 Purpose

This is the SRS for **Pocket Packet Sniffer (PPS)**, v1.0 — a network capture and analysis tool. We originally scoped this as a hardware device (a Pi-based capture box); we dropped that early on and moved to a pure-software design instead (see 1.4 for why).

### 1.2 Document Conventions

"Shall" = mandatory. "Should"/"may" = nice-to-have, not committed for this submission. Requirements are tagged (`FR-##`, `NFR-##`, `SEC-OBJ-##`/`SEC-REQ-##`) so the Test Plan and Architecture doc can reference them directly. We didn't do formal priority scoring per requirement — just a High/Medium/Low call per feature in Section 4.

### 1.3 Intended Audience and Reading Suggestions

Written for our team, our instructor, and whoever inherits this after us. Grading? Start with Section 4, Section 5.3, and Appendix B. Joining the project mid-way? Read 1–2 once, then use Section 4 as your checklist.

### 1.4 Product Scope

PPS captures and makes sense of network traffic — Wi-Fi, BLE, Ethernet — and shows it on a dashboard. We were originally going to build this as an actual Pi-based device, but decided that sourcing hardware (monitor-mode adapter, ESP32, battery, enclosure) and debugging it on top of the software wasn't a good use of our time for a course that's grading software engineering, not hardware integration.

So "pocket" now means small software footprint, not a physical box — a Python service that runs on a laptop, VM, or Pi if someone wants to point it at one. That opened up something more interesting than what we had before: the **same agent can run on several machines at once**, all reporting into one central dashboard. That's a more useful setup than one box in one spot, and a harder problem than reading packets off a single NIC.

Two capture paths: **live capture** off whatever the host machine supports, and **importing an existing PCAP file** for offline analysis through the same pipeline — mainly so the tool still works for anyone whose laptop Wi-Fi card doesn't do monitor mode.

Zeek still handles turning packets into readable logs; we're adding a couple of our own Zeek scripts (4.2) plus a statistical anomaly detector we're building from scratch (4.3).

Intended for authorized use only — a student or small team looking at a network they already have permission on. Out of scope: packet injection, Wi-Fi key cracking, a public cloud-hosted dashboard.

### 1.5 References

1. IEEE Std 830-1998 — this SRS follows this template.
2. IEEE Std 829-2008 — used for the companion Test Plan.
3. Zeek documentation, https://docs.zeek.org
4. IEEE 802.11-2020 (Wi-Fi MAC/PHY spec).
5. Bluetooth Core Specification v5.3, Bluetooth SIG.
6. `SE_Mini_Project_Deliverables_Part-1.pdf` — course deliverables brief.

---

## 2. Overall Description

### 2.1 Product Perspective

New, self-contained product. Four pieces:

- **Capture layer** — Python around `libpcap`/`scapy`/`tshark` for Wi-Fi and Ethernet, BLE via the host's Bluetooth radio (BlueZ). Live or imported PCAP, same pipeline after that.
- **Analysis layer** — Zeek, plus our custom detection scripts (4.2), plus a separate anomaly engine (4.3).
- **Dashboard/aggregator** — FastAPI backend serving the browser UI; also where multiple agents come together into one view.
- The agent is the same package whether it's running alone or as one of ten — we didn't want two separate code paths for "single" vs "fleet" mode.

```mermaid
flowchart TB
    subgraph AGENT["Sniffer Agent — one process, runs on any host"]
        WNIC["Wi-Fi adapter\n(monitor mode, where available)"]
        BLEIF["Host Bluetooth radio"]
        ETHIF["Ethernet NIC\n(promiscuous mode)"]
        PCAPIN["Imported PCAP file"]
        CAP["Capture Service"]
        ZEEK["Zeek + our detection scripts"]
        ANOM["Anomaly Detection Engine"]
        STORE[("Local storage:\nPCAP + logs")]
        AGENTAPI["Agent API\n(authenticated)"]
    end
    OTHER["...other agents\n(different machine / segment)"]
    SERVER["Central Dashboard\n& Aggregator"]
    WEBUI["Operator / Admin browser"]

    WNIC --> CAP
    BLEIF --> CAP
    ETHIF --> CAP
    PCAPIN --> CAP
    CAP --> STORE
    STORE --> ZEEK
    STORE --> ANOM
    ZEEK --> STORE
    ANOM --> STORE
    STORE --> AGENTAPI
    AGENTAPI --> SERVER
    OTHER -.reports into.-> SERVER
    SERVER <--> WEBUI
```

### 2.2 Product Functions

- Capture live traffic or import an existing PCAP.
- Run it through Zeek + our detection scripts, and separately through the anomaly detector.
- Register agents against a central dashboard, see all of them in one place.
- Filter, search, and export any session.
- Track devices seen, flag probable matches across interfaces.
- Gate all of it behind a login.

### 2.3 User Classes and Characteristics

| User Class | Who this is | What they need |
|---|---|---|
| **Operator** | Runs sessions, watches the dashboard | Doesn't need to know Zeek's scripting or how the anomaly engine works internally |
| **Admin** | Registers agents, manages accounts and policy | Comfortable with the CLI, API keys/certs, security tooling |
| **Instructor/Evaluator** | Grades this | Reads the docs and watches a demo, doesn't operate it |

For our own dev/demo, we'll mostly be both Operator and Admin, but the software still treats them as separate roles.

### 2.4 Operating Environment

- **Target OS:** Linux primarily (least friction for monitor-mode Wi-Fi, promiscuous Ethernet, BlueZ). macOS/Windows supported for PCAP-import and dashboard viewing; live capture there is best-effort.
- **Runtime:** Python 3.11+, Zeek 6.x, `tshark`/`tcpdump`, SQLite, FastAPI, a lightweight JS frontend.
- **Deployment:** `pip install` or a Docker container. Adding another agent is just running the same package on another machine, pointed at the same dashboard.
- **Client:** any recent Chrome/Firefox/Edge.

### 2.5 Design and Implementation Constraints

- Passive capture only — no injection or transmission on monitored interfaces.
- Raw captures stay on the agent's own machine; only summarized data/logs get reported to the dashboard.
- Live capture needs elevated host privileges (`CAP_NET_RAW`/root) — PCAP import exists as the path that doesn't.
- Open-source, license-compatible components only (Zeek is BSD; capture libs are GPL/BSD).

### 2.6 User Documentation

A short operator quick-start and a one-page admin guide, both as Markdown in the repo alongside this document.

### 2.7 Assumptions and Dependencies

- Whoever runs this has authorization for the network it's pointed at — we assume this, we don't verify it in software.
- At least one team laptop has monitor-mode Wi-Fi; otherwise live Wi-Fi testing falls back to sample PCAPs.
- Zeek has a usable build for whatever OS/arch we develop and demo on.
- One central dashboard per deployment — no multi-dashboard federation in this version.

---

## 3. External Interface Requirements

### 3.1 User Interfaces

Single-page web app: login, a live view (per-agent and combined stats, protocol breakdown, top talkers, interface start/stop), a history view across all agents, an alerts panel (Zeek notices and anomaly flags, visually distinguished), and an Admin-only agent management screen. Browser only, no native app.

### 3.2 Hardware Interfaces

None required. The software uses whatever capture-capable interfaces the host already has (Wi-Fi, Ethernet, Bluetooth). No dedicated or proprietary hardware — where the host lacks an interface, PCAP import is the fallback.

### 3.3 Software Interfaces

- Zeek (CLI), producing `conn.log`, `dns.log`, `http.log`, `notice.log` at minimum, plus our own script output.
- BlueZ D-Bus API for BLE scanning.
- `libpcap` via `scapy`/`tshark` for Wi-Fi and Ethernet.
- SQLite for session and agent metadata (not raw packets).
- An internal **Agent API** (REST over HTTPS) for registration and reporting.

### 3.4 Communications Interfaces

Both the agent-to-dashboard link and the dashboard-to-browser link run over HTTPS (TLS 1.2+) only. Each agent authenticates individually (SEC-REQ-06); unregistered/unauthenticated agent data is rejected, not silently dropped.

---

## 4. System Features

Eight features, one owner each.

### 4.1 Multi-Interface & Offline Packet Capture

#### 4.1.1 Description and Priority

The foundation — everything else needs frames in a PCAP first. **Priority: High.**

#### 4.1.2 Stimulus/Response Sequences

Operator picks an interface, hits Start → agent writes a new PCAPNG, counters start moving. Hits Stop → file closes cleanly. Or: Operator uploads an existing PCAP → treated as a completed session, same downstream pipeline.

#### 4.1.3 Functional Requirements

- **FR-01:** The system shall capture IEEE 802.11 frames in monitor mode where the host's Wi-Fi adapter supports it.
- **FR-02:** The system shall capture BLE advertisement and scan-response packets via the host's Bluetooth radio.
- **FR-03:** The system shall capture Ethernet frames via promiscuous-mode capture on a host interface.
- **FR-04:** The system shall timestamp each frame using a monotonic clock accurate to within 1 millisecond.
- **FR-05:** The system shall write captured frames to local storage in PCAPNG format, one file per session.
- **FR-06:** The system shall accept an uploaded PCAP/PCAPNG file and process it through the same pipeline as a live session.

### 4.2 Zeek-Based Analysis & Custom Detection Scripts

#### 4.2.1 Description and Priority

Zeek gives structured logs out of the box; we're adding our own detections on top. **Priority: High.**

#### 4.2.2 Stimulus/Response Sequences

Session ends → Zeek runs automatically, our custom scripts run in the same pass → any Notice shows up in the dashboard's alerts panel.

#### 4.2.3 Functional Requirements

- **FR-07:** The system shall run each completed session through Zeek, generating at minimum `conn.log`, `dns.log`, `http.log`, and `notice.log`.
- **FR-08:** The system shall include custom Zeek scripts for at least ARP spoofing (conflicting MAC-to-IP bindings) and rogue/evil-twin AP detection (same SSID from an unexpected BSSID).

### 4.3 Statistical Anomaly Detection

#### 4.3.1 Description and Priority

The one piece we're building from scratch rather than wiring up existing tools. **Priority: Medium** — valuable, but not a blocker for the rest if time runs short.

#### 4.3.2 Stimulus/Response Sequences

Engine keeps a rolling per-host, per-protocol baseline. When a value strays past a configurable threshold, it raises an anomaly entry — kept visually separate from Zeek's notices since they're catching different kinds of things.

#### 4.3.3 Functional Requirements

- **FR-09:** The system shall maintain a rolling statistical baseline (mean/standard deviation over a configurable window) per host and protocol, and raise a distinct anomaly entry when a live value deviates beyond a configurable threshold (default 3 standard deviations).

### 4.4 Live Dashboard, Session Control & Alerting

#### 4.4.1 Description and Priority

What an Operator mostly looks at. **Priority: High.**

#### 4.4.2 Stimulus/Response Sequences

Dashboard updates on its own during an active session. Past sessions across all agents are listed and reopenable. Alerts appear tagged with agent and source detector.

#### 4.4.3 Functional Requirements

- **FR-10:** The system shall surface a dashboard alert for every Zeek Notice and anomaly flag, labeled by source and originating agent.
- **FR-11:** The system shall refresh the live dashboard view at least every 5 seconds during an active session.
- **FR-12:** The system shall let the Operator start/stop capture on any interface, on any agent they have access to, independently.
- **FR-13:** The system shall retain session metadata for at least the last 50 sessions per agent.

### 4.5 Filtering, Search and Export

#### 4.5.1 Description and Priority

Makes the data usable after the fact. **Priority: Medium.**

#### 4.5.2 Stimulus/Response Sequences

Operator filters a live or historical session → view updates. Requests export → gets one archive with PCAPNG plus Zeek logs.

#### 4.5.3 Functional Requirements

- **FR-14:** The system shall let the Operator filter the traffic view by protocol, address, time range, and agent.
- **FR-15:** The system shall let the Operator export a session (PCAPNG plus logs) as a single archive.

### 4.6 Device Inventory & Cross-Interface Correlation

#### 4.6.1 Description and Priority

A "what's out there" view, plus a stretch feature that's specifically interesting now that we're software-only. **Priority: Medium.**

#### 4.6.2 Stimulus/Response Sequences

Each unique MAC/BLE address gets added to a running list with a vendor name where recognized. Same vendor OUI on both Wi-Fi and BLE within an overlapping window → flagged as a probable match.

#### 4.6.3 Functional Requirements

- **FR-16:** The system shall list unique devices by MAC/BLE address, resolving the manufacturer via OUI lookup where recognized.
- **FR-17:** The system shall attempt to correlate a device across interfaces using vendor-match and time-overlap heuristics, clearly labeled as "probable," not confirmed.

### 4.7 Distributed Multi-Agent Monitoring

#### 4.7.1 Description and Priority

What makes "portable" mean something again without hardware. **Priority: High** — the feature that most differentiates this from a Wireshark wrapper.

#### 4.7.2 Stimulus/Response Sequences

Admin installs the agent elsewhere, points it at the dashboard, provisions credentials → agent registers itself → shows up in the agent list, sessions visible alongside everyone else's.

#### 4.7.3 Functional Requirements

- **FR-18:** The system shall let an Admin register a new agent, issuing a unique credential (API key or client certificate) at registration.
- **FR-19:** The system shall aggregate and display live/historical data from all registered, authenticated agents in one unified view, with the ability to drill into any single agent.

### 4.8 Authentication and Access Control

#### 4.8.1 Description and Priority

Gatekeeping for everything above. **Priority: High.**

#### 4.8.2 Stimulus/Response Sequences

Anyone reaching the dashboard hits a login first; nothing else is reachable until that succeeds.

#### 4.8.3 Functional Requirements

- **FR-20:** The system shall require the Operator/Admin to authenticate before any capture-control, configuration, or export action.

---

## 5. Other Nonfunctional Requirements

### 5.1 Performance Requirements

- **NFR-01:** A single agent shall sustain capture at up to 50 Mbps aggregate throughput with no more than 1% frame loss, over a continuous 10-minute window, on commodity laptop-class hardware.
- **NFR-02:** The system shall support at least 8 hours of continuous capture per agent at typical office load (≤5 Mbps average) within a 64 GB storage budget before log rotation.

### 5.2 Safety Requirements

No physical safety hazards, but treating **data safety** as the equivalent: a session must never be silently lost. If an agent is killed mid-session, whatever was flushed to disk shall remain a valid, readable PCAPNG rather than a corrupted one.

### 5.3 Security Requirements

**Security Objectives:**

- **SEC-OBJ-01:** Protect captured traffic and derived logs — which can contain sensitive data — from unauthorized access, at rest and in transit.
- **SEC-OBJ-02:** Only an authenticated, authorized user can configure the system or control a capture.
- **SEC-OBJ-03:** The system shouldn't become a way into the networks it's watching.
- **SEC-OBJ-04:** Only trusted, registered agents can contribute data into the dashboard.

**Security Requirements:**

- **SEC-REQ-01** *(→ SEC-OBJ-01)*: PCAP files and Zeek logs shall be encrypted at rest (AES-256), key derived from an Operator-supplied passphrase, never stored in plaintext.
- **SEC-REQ-02** *(→ SEC-OBJ-01)*: All agent-to-dashboard and dashboard-to-browser traffic shall run over TLS 1.2+; plain HTTP disabled by default.
- **SEC-REQ-03** *(→ SEC-OBJ-02)*: Dashboard login required (Argon2-hashed passwords) before any capture-control, config, or export action; account locks for 15 minutes after 5 failed attempts.
- **SEC-REQ-04** *(→ SEC-OBJ-03)*: The dashboard/management API shall bind only to an explicitly configured management address, never an interface being actively captured on.
- **SEC-REQ-05** *(→ SEC-OBJ-02)*: An audit log shall record session start/stop, exports, and config changes — who and when.
- **SEC-REQ-06** *(→ SEC-OBJ-04)*: Each agent authenticates via a per-agent API key or client certificate issued at registration (FR-18); the dashboard rejects data from unregistered/unauthenticated agents outright.

### 5.4 Software Quality Attributes

 - **NFR-03 (Usability):** A first-time Operator shall get a session running (or import a sample PCAP) and see live stats within 5 minutes, without consulting documentation. The requirement shall be evaluated with at least three first-time users, and at least two of the three users shall complete the task within 5 minutes.

- **NFR-04 (Maintainability):** Each major component of the PPS system shall be organized as an independently testable software package with unit tests covering at least 70% of its statements. Statement coverage shall be measured using the project's automated test-coverage report, and each major component shall individually meet the 70% threshold.

- **NFR-05 (Reliability):** A single agent shall run unattended for at least 4 continuous hours without a manual restart.

- **NFR-06 (Resource footprint):** A single agent shall use no more than 500 MB RAM at idle and no more than one CPU core sustained during typical office network load. RAM and CPU usage shall be measured using the host operating system's resource-monitoring tools during a defined test interval.

- **NFR-07 (Scalability):** The central dashboard shall support at least 10 simultaneously registered and authenticated agents while maintaining a live-view refresh interval of no more than 10 seconds. The requirement shall be validated by running 10 test agents concurrently and measuring the dashboard refresh interval.

- **NFR-08 (Compatibility):** The dashboard shall render all core dashboard functions correctly on the current supported versions of Chrome, Firefox, and Edge at a viewport width of 360 pixels or greater. Compatibility shall be verified by executing the core dashboard test cases on each browser.

### 5.5 Business Rules

- Only Admin accounts can register agents, manage users, or change capture policy. Operators can run, view, and export sessions — nothing more.

---

## 6. Other Requirements

Nothing beyond what's already covered — no extra database, i18n, or legal requirements beyond the authorized-use assumption in 2.7.

---

## Appendix A: Glossary

| Term | Definition |
|---|---|
| Agent | A single running instance of PPS on one host |
| Central Dashboard / Aggregator | The backend agents report into; what Operators/Admins view |
| BLE | Bluetooth Low Energy |
| PCAP / PCAPNG | Standard binary formats for storing captured traffic |
| Zeek | Open-source network monitoring framework — raw traffic to structured logs and "notices" |
| Monitor Mode | A Wi-Fi mode that captures all 802.11 frames on a channel without associating |
| OUI | First 3 bytes of a MAC address, identifies the manufacturer |
| Baseline | Rolling mean/std-dev of a host's traffic behavior, used by the anomaly engine |
| Operator | End user running capture sessions |
| Admin | Privileged user managing agents, accounts, and policy |

## Appendix B: Analysis Models

### B.1 Use Case Diagram (UML)

![PPS use case diagram: Operator and Admin actors, ten use cases inside the Pocket Packet Sniffer system boundary, with Start Capture Session, Import PCAP File, Export Capture Session and Register Monitoring Agent including Authenticate](diagrams/use_case_diagram.svg)

The Operator starts and stops capture sessions, imports PCAP files, views the live dashboard and alerts, filters traffic and exports sessions. The Admin registers monitoring agents and manages user accounts. Both actors authenticate; starting a capture, importing, exporting and registering an agent each include Authenticate (FR-20, SEC-REQ-03).

### B.2 Use Case Model (text version)

The same model in Mermaid, so it can be edited and reviewed as text:

```mermaid
flowchart LR
    Operator([Operator])
    Admin([Admin])

    subgraph System["Pocket Packet Sniffer"]
        UC1((Authenticate))
        UC2((Start Capture Session))
        UC3((Stop Capture Session))
        UC4((Import PCAP File))
        UC5((View Live Dashboard))
        UC6((Filter / Search Traffic))
        UC7((Export Capture Session))
        UC8((View Alerts / Anomalies))
        UC9((Register Monitoring Agent))
        UC10((Manage User Accounts))
    end

    Operator --> UC1
    Operator --> UC2
    Operator --> UC3
    Operator --> UC4
    Operator --> UC5
    Operator --> UC6
    Operator --> UC7
    Operator --> UC8

    Admin --> UC1
    Admin --> UC9
    Admin --> UC10

    UC2 -. includes .-> UC1
    UC4 -. includes .-> UC1
    UC7 -. includes .-> UC1
    UC9 -. includes .-> UC1
```

### B.3 Use Case Description: Register Monitoring Agent

| Field | Description |
|---|---|
| Use Case | Register Monitoring Agent |
| Actor | Admin |
| Preconditions | Admin authenticated; agent software installed and reachable on target machine. |
| Main Flow | Admin opens agent management → generates a credential → enters it on the new agent → agent connects, authenticates, appears in the dashboard's agent list. |
| Postconditions | New agent's sessions visible in the unified dashboard (FR-19). |
| Related Requirements | FR-18, FR-19, SEC-REQ-06 |

## Appendix C: To Be Determined List

All three items were decided during implementation. The original question is kept for reference.

| # | Original question | Decision | Where |
|---|---|---|---|
| 1 | Whether Windows/macOS live capture is worth supporting for the demo, or whether we lean on PCAP import outside the Linux dev machines. | **Resolved.** Live capture is supported on Windows (Npcap) and Linux: Ethernet (#10), Wi-Fi monitor mode (#27) and BLE (#28). Zeek runs in Docker on Windows. PCAP import works on every platform. macOS was not tested. | `docs/Deviations.md` DEV-06, DEV-08; `docs/WiFi_Capture.md`, `docs/BLE_Capture.md` |
| 2 | Anomaly-detection threshold (currently 3 std-dev) — needs tuning against real sample data. | **Resolved.** Default kept at 3 standard deviations over a 30-interval window of 10-second intervals, configurable with `PPS_ANOMALY_THRESHOLD`, `PPS_ANOMALY_WINDOW` and `PPS_ANOMALY_BUCKET_SECONDS` (#78). It was tuned on synthetic captures only, not real office traffic. | `src/pps_analysis/anomaly.py`; `docs/Deviations.md` DEV-15 |
| 3 | Agent-to-dashboard auth mechanism — leaning API keys over mutual TLS for time's sake, not fully decided (SEC-REQ-06). | **Resolved.** Per-agent API keys (`pps_<key-id>.<secret>`, SHA-256 digest stored, sent as a Bearer token over TLS) issued by an Admin (#17), without a separate enrollment step. | `docs/Deviations.md` DEV-13 |

## Implementation Status

The requirements above are the agreed baseline and have not been rewritten to match the build. Where the delivered system differs, the difference and its reason are recorded in [Deviations.md](Deviations.md) (DEV-01 to DEV-15), and the result for every requirement is in the [System Validation Report](reports/System_Validation_Report.md): of 34 requirements, 26 are met, 4 partly met, 1 not met (SEC-REQ-01, encryption at rest) and 3 not tested (NFR-01, NFR-02, NFR-05).
