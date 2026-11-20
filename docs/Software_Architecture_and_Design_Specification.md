# Software Architecture & Design Specification

## Pocket Packet Sniffer (PPS)

**Project:** PES University — Software Engineering Mini Project
**Document version:** 1.2
**Date:** 27 September 2026 (as-built notes added 19 November 2026)
**Requirements baseline:** [SRS.md](SRS.md), latest version per its own revision history
**Document ownership:** PPS project team; reviewer and approval details to be assigned by the team

## Revision History

| Name | Date | Reason For Changes | Version |
|---|---|---|---|
| PPS project team | 27-Sep-2026 | Initial architecture and design specification | 1.0 |
| Akshat Sharma | 28-Sep-2026 | Corrected baseline reference (Test Plan is present in the repo) and removed the pinned commit hash so this stops going stale on every SRS update | 1.1 |
| Akshat Sharma | 19-Nov-2026 | Added the As-Built Status section and short as-built notes at the sections where the delivered system differs (Sprints 1 to 3). The design itself is unchanged | 1.2 |

## Contents

- [As-Built Status (November 2026)](#as-built-status-november-2026)
1. [Introduction](#1-introduction)
2. [Design Stakeholders, Concerns, and Viewpoints](#2-design-stakeholders-concerns-and-viewpoints)
3. [Architecture Description](#3-architecture-description)
4. [Security Architecture](#4-security-architecture)
5. [Requirements Traceability](#5-requirements-traceability)
6. [Detailed Component and Data Design](#6-detailed-component-and-data-design)
7. [UML Interaction Design](#7-uml-interaction-design)
8. [API Design](#8-api-design)
9. [Error Handling and Recovery](#9-error-handling-and-recovery)
10. [Design Verification and Test-Plan Handoff](#10-design-verification-and-test-plan-handoff)
11. [Design Decisions and Open Issues](#11-design-decisions-and-open-issues)
12. [References](#12-references)

## As-Built Status (November 2026)

This document is the design baseline written before implementation. It has been kept as designed; the delivered system (release v1.1 plus Sprint 3) is simpler in the places below. Each difference, with its reason and impact, is recorded in [Deviations.md](Deviations.md).

| SAD section | Designed | As built | Deviation |
|---|---|---|---|
| 3.2, 3.4, 4.8 | Unprivileged central service; capture only in a restricted agent helper | The central service starts captures itself through `CaptureManager`, so it needs capture privileges (Npcap and administrator rights on Windows) | DEV-03 |
| 4.4, 8.3 | Pending agent plus one-use enrollment secret (10-minute expiry), then `POST /agent/enroll` | `POST /api/v1/agents` (Admin) returns the operational API key once; same key format and SHA-256 digest; revoke and re-register to rotate | DEV-13 |
| 4.6 | Captures and Zeek logs encrypted at rest | AES-256-GCM post-completion encryption added in working copy; live capture/analysis still has transient plaintext and historical files need migration | Security implementation update (SEC-REQ-01) |
| 4.8 | Audit of session start/stop, exports and configuration changes | Added capture lifecycle, export, user creation and agent register/revoke events with Admin-only event retrieval; verification pending | Security implementation update (SEC-REQ-05) |
| 6.1 | Six separately installable packages | One installable project; the five Python packages keep the same boundaries | DEV-01 |
| 6.4 | Long-lived anomaly instance fed with live metric buckets | Anomaly check runs on each completed or imported session | DEV-15 |
| 7.1 (SD-01) | Central records a command; the agent polls, runs the capture and acknowledges | Central starts and stops the capture directly | DEV-03 |
| 7.2 (SD-02), 8.5 | Browser upload with a short-lived transfer grant to the agent | `pps-agent import <file>` on the agent host; same analysis pipeline | DEV-04 |
| 8.3, 9.3 | Durable outbox with acknowledgements and retries | `pps-agent report` sends sessions and alerts, once or every `--interval` seconds; re-sending is idempotent | DEV-02 |
| 4.3 | CSRF token | `SameSite=Strict`, HttpOnly session cookie | DEV-09 |
| 4.5 | Certificates from a configured authority | Self-signed certificate generated on first start; agents trust it with `--cafile` | DEV-10 |

## 1. Introduction

### 1.1 Purpose

This document describes the proposed architecture and detailed software design of Pocket Packet Sniffer. It translates the SRS into component responsibilities, deployment boundaries, interfaces, security controls, and runtime behavior that developers can implement and the companion Test Plan can verify.

This design was written before implementation (September 2026), so its statements describe the intended behavior. The system has since been built and tested; where the build differs from this design, see the As-Built Status section above and [Deviations.md](Deviations.md).

### 1.2 Standards Basis and Organization

The document is organized as an IEEE 1016-2009 Software Design Description: it identifies stakeholders and design concerns, defines viewpoints and their notation, and records design elements, relationships, constraints, and rationale. Architecture and detailed design appear in separate sections for the course deliverable.

IEEE 1016 defines the information content and organization of a design description; this document uses a project-specific numbered structure. It does not claim certified conformance or reproduce the standard's text. The official IEEE listing currently identifies the 2009 standard as inactive-reserved; it is used here as the academic formatting basis.

### 1.3 Scope

PPS is a passive network capture and analysis system with independently deployed monitoring agents and one central dashboard. It supports live capture where host interfaces permit it, offline PCAP/PCAPNG import, Zeek analysis, custom detections, statistical anomalies, device inventory, and authenticated session management.

The design covers the browser application, central services, agent services, capture adapters, analysis workers, storage, and communication between them. Packet injection, key cracking, dedicated capture hardware, public cloud deployment, and multi-dashboard federation remain outside scope, consistent with SRS Sections 1.4 and 2.7.

### 1.4 Definitions and Conventions

| Term | Meaning |
|---|---|
| Agent | PPS software deployed on a monitored host; distinct from an AI agent |
| Control plane | Registration, authentication, session commands, configuration, and health reporting |
| Data plane | Captured frames, normalized observations, analysis results, and summary reporting |
| Observation | A normalized record derived from a frame, BLE advertisement, or analyzer output |
| Session | One independently controlled capture or import operation owned by an agent |
| Outbox | Persistent agent-local queue of reports awaiting central acknowledgement |
| Design decision (`AD-xx`) | A proposed implementation choice with rationale and review status |
| Requirement identifier | An unchanged `FR`, `NFR`, or `SEC` identifier from the SRS |

“Shall” denotes an inherited SRS obligation. “Proposed” identifies a choice introduced by this design. Derived implementation rules do not silently replace or amend requirements.

### 1.5 Baseline and Dependencies

The baseline is the SRS as tracked in its own revision history table (`docs/SRS.md`) — refer there for the current version rather than a version number pinned in this document, since the SRS has already been revised more than once since this design was drafted.

The companion Test Plan (`docs/Test_Plan.md`) is present in this repository and was prepared by Samhitha. This document's traceability tables (Section 5) use the same requirement IDs so both documents stay aligned without duplicating each other's content.

## 2. Design Stakeholders, Concerns, and Viewpoints

### 2.1 Stakeholders and Concerns

| Stakeholder | Principal concerns |
|---|---|
| Operator | Clear capture status, timely statistics, meaningful alerts, usable history and export, recoverable failures |
| Administrator | Agent identity, role enforcement, credential revocation, deployment, storage limits, auditability |
| Developer | Explicit component contracts, separation of privileges, testable analysis, manageable concurrency |
| Test-plan author | Traceable requirements, observable outcomes, reproducible fixtures, fault and load scenarios |
| Instructor/evaluator | Consistency with the SRS, justified architecture, understandable UML, feasible project scope |

### 2.2 Viewpoint Definitions

| Viewpoint | Design concerns | Elements and notation | Document location |
|---|---|---|---|
| Context and composition | System boundary, ownership, dependencies | Components, provided services, dependencies; Mermaid component view | Section 3 |
| Deployment | Processes, hosts, privilege and network boundaries | Nodes, execution artifacts, connections; Mermaid deployment view | Section 3.4 |
| Security | Identity, authorization, secrets, untrusted input | Trust boundaries, assets, controls, threat/control mapping | Section 4 |
| Information | Persistence, identity, relationships, lifecycle | Entities, keys, constraints, retention rules | Section 6 |
| Interaction | Ordering, asynchronous work, alternate and failure paths | UML sequence diagrams with participants and combined fragments | Section 7 |
| Interface | API contracts, validation, compatibility | HTTP operations, schemas, authentication and status semantics | Section 8 |
| Recovery | Partial failure, restart, retries, resource exhaustion | State transitions, error taxonomy, recovery rules | Section 9 |

Diagrams use Mermaid code blocks for Markdown rendering. The component and deployment views use flowchart notation to show responsibilities, dependencies, host boundaries, and privilege boundaries; they are architectural views rather than formal UML component/deployment notation. Section 7 will use Mermaid sequence diagrams for UML interactions. Each view has a prose explanation so the document remains readable without rendering.

## 3. Architecture Description

### 3.1 Architectural Pattern

**Proposed pattern: distributed client–server architecture with a layered central application and a pipeline-based monitoring agent.**

The central service manages users, agent registration, commands, summary queries, and the browser UI. Each monitoring host runs the same agent package, which owns its capture devices, local artifacts, and analysis pipeline. Within each deployment, modules have explicit contracts; they are not all separate network services.

The central application's layers are HTTP/UI delivery, application services, and persistence. The agent's pipeline is capture/import → local artifact storage and normalized observations → analysis → local results → summary reporting. Live observations feed dashboard counters and the anomaly engine; final Zeek processing occurs when a session closes, as specified in FR-07.

This structure supports standalone and distributed use without maintaining two agent implementations. In standalone deployment, one central service and one agent run on the same host with the same authenticated contracts. In distributed deployment, additional agents use those contracts over HTTPS.

**Rationale:** capture continues locally during a central outage, raw files remain on their originating host, and capture privileges can be isolated from browser-facing services. Pipeline interfaces allow capture adapters and analyzers to be tested independently. A service for every module would add deployment and distributed transaction overhead that the course scope does not require.

**Trade-offs:** the central service is a single point of dashboard availability; an outage delays cross-agent visibility and remote control. Local queues consume disk during outages. SQLite is suitable for the proposed initial deployment, but write contention must be checked against the ten-agent target rather than assumed acceptable.

### 3.2 Component Diagram

The diagram shows logical components, not one operating-system process per box. Arrows denote service use or data transfer, with the direction explained by their labels.

```mermaid
flowchart TB
    OP([Operator]) --> UI
    ADMIN([Administrator]) --> UI
    subgraph CENTRAL["Central deployment"]
        UI["Browser UI"] -->|HTTPS requests| API["Management and Query API"]
        API -->|Authenticate and authorize| IAM["Identity and Access Service"]
        API -->|Register agents and issue commands| REG["Agent Registry and Command Service"]
        API -->|Query summaries and alerts| ING["Report Ingestion and Query Service"]
        API -->|Record actions| AUDIT["Audit Service"]
        IAM --> CDB[("Central Metadata Store")]
        REG --> CDB
        ING --> CDB
        AUDIT --> CDB
    end
    subgraph AGENT["Monitoring host — repeated per agent"]
        COORD["Agent Coordinator"] -->|Start, stop, import| CAP["Capture / Import Service"]
        CAP -->|Acquire records| ADAPT["Capture Adapters"]
        CAP -->|Persist frames and imports| ART["Artifact and Key Service"]
        CAP -->|Frame and advertisement observations| NORM["Observation Normalizer"]
        NORM -->|Live metrics| ANOM["Statistical Anomaly Engine"]
        NORM -->|Address, vendor, time evidence| DEV["Device Inventory / Correlator"]
        COORD -->|Queue closed-session analysis| WORK["Analysis Worker"]
        WORK -->|Protected artifact access| ART
        WORK -->|Invoke approved scripts| ZEEK["Zeek + Custom Scripts"]
        ZEEK -->|Structured results| WORK
        WORK -->|Normalized log observations| DEV
        WORK -->|Results and job state| LDB[("Local Metadata Store")]
        ANOM -->|Anomaly results| LDB
        DEV -->|Inventory and probable matches| LDB
        ART -->|Encrypted reads and writes| FILES["Encrypted Capture and Log Files"]
        ART -->|Artifact metadata| LDB
        COORD -->|Session and command state| LDB
        REP["Reporting Client and Outbox"] -->|Read summaries and durable outbox| LDB
    end
    COORD -->|HTTPS command polling and acknowledgement| REG
    REP -->|HTTPS reports| ING
    ING -->|Acknowledgements| REP
```

### 3.3 Component Descriptions and Ownership

| ID | Component | Responsibility and owned information | Main contracts |
|---|---|---|---|
| C-01 | Browser UI | Login, live and historical views, filters, alerts, session controls, administrative screens; no authoritative authorization decisions | Management/query API |
| C-02 | Management and Query API | Validate requests, apply server-side access checks, dispatch operations, serialize responses | Browser HTTPS interface; application services |
| C-03 | Identity and Access Service | User identities, Argon2 password verification, login lockout, roles, session credentials, agent credential verification | Authentication and authorization checks |
| C-04 | Agent Registry and Command Service | Agent identities, health, credential lifecycle, agent access assignments, durable session commands and acknowledgements | Agent control channel; administrative operations |
| C-05 | Report Ingestion and Query Service | Accept authenticated agent summaries, deduplicate reports, build per-agent and combined views; retain provenance | Reporting channel; filtered queries |
| C-06 | Audit Service | Append security and operational action records with actor, target, time, and outcome | Audit-record submission and restricted retrieval |
| A-01 | Agent Coordinator | Agent lifecycle, interface ownership, session state, command execution, analysis scheduling; no central ownership of raw files | Control polling; capture and worker contracts |
| A-02 | Capture / Import Service | Start/stop independent captures, validate imports, track counters, close sessions cleanly | Capture adapters; artifact writes; observations |
| A-03 | Capture Adapters | Host-specific Wi-Fi/Ethernet acquisition and BlueZ BLE observations; report capabilities and unsupported modes | Common capture-adapter contract |
| A-04 | Observation Normalizer | Convert acquisition records into protocol/address/time observations without treating BLE advertisements as IP traffic | Metrics and device-observation contracts |
| A-05 | Analysis Worker | Execute bounded analysis jobs, track completion, normalize outputs, record analyzer failure separately from capture success | Artifact reads; Zeek subprocess; local results |
| A-06 | Zeek and Custom Scripts | Produce applicable protocol logs and detection notices from supported input; custom ARP/AP detection feasibility remains open | Approved subprocess arguments; structured logs |
| A-07 | Statistical Anomaly Engine | Maintain configurable per-host/protocol rolling statistics and create source-labelled anomaly entries | Normalized metric stream; anomaly results |
| A-08 | Device Inventory / Correlator | Unique address inventory, OUI enrichment where available, vendor/time evidence for probable matches | Normalized observations and analyzer results |
| A-09 | Artifact and Key Service | Encrypted capture/log persistence, controlled analyzer access, artifact manifests, export assembly, key lifecycle | Protected reader/writer and export contracts |
| A-10 | Reporting Client and Outbox | Durable summary reporting, reconnect/backoff, acknowledgement tracking; omit raw capture payloads | Central ingestion API |
| D-01 | Central Metadata Store | Users, agents, permissions, commands, received summaries, alert indexes, audit records | Central persistence layer; no raw captures |
| D-02 | Agent Local Metadata Store | Sessions, artifact references, analysis jobs, metrics/results, command deduplication, pending reports | Agent persistence layer |
| D-03 | Encrypted Artifact Files | Capture files and derived logs on the monitoring host | Artifact service only |

Central and local stores are separate SQLite databases in the initial proposal. Each deployment owns its database file; databases are not shared over a network filesystem. Capture adapters and analysis workers are separately executable packages/processes where privilege or workload isolation requires it, while central application modules remain one deployable package. Final package boundaries must be checked against NFR-04 during detailed design.

### 3.4 Deployment Diagram

> **As built:** the central service also runs live capture, so it is not unprivileged (DEV-03).

```mermaid
flowchart TB
    subgraph CLIENT["Operator / Admin device"]
        BROWSER["Web browser"]
    end
    subgraph CENTRAL["Management host"]
        subgraph CS["Unprivileged central service"]
            APP["FastAPI application + UI assets"]
            DB[("Central SQLite database")]
            APP --> DB
        end
    end
    subgraph HOST["Monitoring host — 1 to 10 agents initially"]
        subgraph AS["Unprivileged agent service"]
            AGENT["Coordinator + reporting client"]
            ANALYSIS["Analysis worker / Zeek"]
            LOCAL[("Agent SQLite database")]
            STORAGE["Encrypted PCAPNG + logs"]
            AGENT --> LOCAL
            AGENT --> STORAGE
            ANALYSIS -->|Controlled artifact access| STORAGE
        end
        subgraph HELPER["Restricted capture helper"]
            ADAPTER["Capture adapters"]
        end
        NIC["Host Wi-Fi / Ethernet / Bluetooth interfaces"]
        AGENT -->|Local IPC capture commands| ADAPTER
        ADAPTER -->|Host capture capabilities| NIC
    end
    BROWSER -->|HTTPS to management address| APP
    AGENT -->|Outbound HTTPS control and reports| APP
```

Linux is the primary agent platform. Windows/macOS initially use offline import unless live adapter support is demonstrated. Containers require explicit host interface access and narrowly scoped capabilities; container packaging alone does not establish capture support.

The management address must satisfy SEC-REQ-04. Standalone placement is allowed only where a distinct management interface/address can satisfy that requirement; a one-interface deployment may require a revised topology or an explicit SRS clarification. This is not resolved by binding indiscriminately to all addresses.

### 3.5 Principal Data and Control Flows

1. **Registration:** an authenticated Admin provisions a distinct agent identity and enrollment credential. The agent presents that credential over HTTPS and subsequently uses its assigned identity for commands and reports. The lifecycle and API contracts are specified in Sections 4.4 and 8.3.
2. **Live session:** the central service records an authorized command. The agent retrieves it, reserves the selected interface, starts a session, writes encrypted artifacts, and reports counters and state. The UI distinguishes a requested operation from an agent-confirmed operation.
3. **Live analysis:** normalized observations update counters, statistical baselines, and device inventory. Agent summaries carry source timestamps and agent/session identifiers so the central service can display freshness and provenance.
4. **Final analysis:** closing a session queues Zeek processing. Logs and notices are retained locally and summaries are reported centrally. A successfully captured session can have failed or unavailable analysis; these outcomes must remain distinct.
5. **Offline import:** the selected agent receives and validates an imported file through a controlled transfer path, persists it securely, and schedules the same applicable analysis stages. Offline metric windows use recorded packet times, not the speed at which the file is replayed.
6. **Export:** an authorized request is routed to the owning agent for archive assembly. A concrete delivery contract must reconcile FR-15 with the SRS rule that raw captures remain on the agent. Raw archives must not be persisted in the central database or report outbox.

### 3.6 Runtime and Quality Constraints

| Concern | Proposed architectural response | Limit or validation needed |
|---|---|---|
| Independent sessions (FR-12) | Per-interface ownership and separate session state; starting one capture does not stop another | Define conflicting requests and adapter resource limits |
| Capture throughput (NFR-01) | Separate capture from expensive analysis; bounded queues and batching | 50 Mbps and ≤1% frame loss require a measured ten-minute run |
| Storage duration (NFR-02) | Storage accounting, retention policy, and rotation at the artifact layer | Encryption overhead, logs, and rotation semantics must fit the 64 GB budget |
| Dashboard freshness (FR-11, NFR-07) | Proposed summary cadence of 2 seconds and UI polling every 5 seconds; explicit stale-agent indicators | Normal operation targets ≤5-second UI refresh; ten-agent load must remain within NFR-07's 10-second bound |
| Reliability (NFR-05) | Durable session/job/outbox state and restart reconciliation | Four-hour unattended operation requires fault/load evidence |
| Footprint (NFR-06) | Bounded workers and queues; no full-capture buffering in RAM | CPU and RAM limits require profiling with a defined typical workload |
| Maintainability (NFR-04) | Capture, analysis, agent, and central package contracts; external tools behind adapters | Independent deployment and ≥70% statement coverage require package-level verification |
| Central outage | Agents continue existing local sessions and retain pending reports; browser marks unavailable control | Remote commands cannot be treated as executed without agent acknowledgement |

### 3.7 Architecture Risks Requiring Review

- **Protocol applicability:** the SRS expects Zeek logs and custom ARP/evil-twin detections, but BLE advertisements and raw monitor-mode Wi-Fi are not interchangeable with Ethernet/IP input. Adapter formats, available Zeek analyzers, and custom-script feasibility must be established. Unsupported analysis must be visible; no fabricated empty-success result.
- **Time semantics:** FR-04 asks for a monotonic clock, while file timestamps and cross-agent correlation need a shared epoch. Proposed design records monotonic elapsed time locally and UTC event time for files/reports. Clock synchronization and the claimed 1 ms accuracy need a precise measurement definition.
- **Encrypted streaming and recovery:** standard capture/analyzer tools ordinarily consume readable packet streams/files. Detailed design must specify encrypted chunk persistence, protected analyzer input, and recovery of complete chunks without leaving plaintext files on disk. A native encrypted container is not itself a PCAPNG file; export/recovery must yield valid PCAPNG to reconcile FR-05 and Section 5.2 with SEC-REQ-01.
- **Live versus completed analysis:** Zeek runs on closed sessions under FR-07. Live UI counters and anomaly flags come from the observation pipeline; Zeek notices become available after analysis. Any requirement for live Zeek detection would require an explicit extension.
- **Export topology:** access to an agent-local raw archive needs a specified secure route, especially when agents only initiate outbound connections. The team must decide whether transient central relaying is acceptable under the raw-data locality constraint.

These are requirements/design questions to resolve before implementation, not approved changes to the SRS.

## 4. Security Architecture

### 4.1 Assets and Trust Model

Protected assets are packet payloads, derived logs, sensitive summary fields, session metadata, user credentials, agent credentials, capture commands, encryption keys, and audit records. A registered agent is authorized to report its own observations; registration does not prove that every observation is truthful. The central service preserves agent provenance and never treats an agent report as an administrative instruction.

Traffic being captured and files being imported are untrusted inputs. The browser, monitoring hosts, and central host cross separate trust boundaries. The privileged capture helper is a further boundary within a monitoring host. TLS protects transport; it does not make an uploaded capture safe to parse.

The design assumes administrators control the operating systems and their management network. Compromise of a running host with root privileges can expose in-memory keys and traffic; local artifact encryption protects locked artifacts, not a fully compromised unlocked runtime. This limitation is relevant to SEC-OBJ-03 and should remain visible in the deployment guide.

### 4.2 Security Boundary View

```mermaid
flowchart LR
    subgraph CLIENT["User-device boundary"]
        B["Browser: authenticated user session"]
    end
    subgraph CENTRAL["Central-host boundary"]
        API["Management API: identity, role and agent-access checks"]
        CTRL["Command service: durable authorized commands"]
        ING["Ingestion: agent identity and schema checks"]
        DB[("Metadata and audit records")]
        API --> CTRL
        API --> DB
        ING --> DB
    end
    subgraph HOST["Monitoring-host boundary"]
        AG["Agent: authenticated control and reporting"]
        ART["Artifact service: memory-resident unlocked keys"]
        ENC["Encrypted artifacts"]
        WORK["Restricted analysis worker"]
        subgraph PRIV["Capture-privilege boundary"]
            HELP["Capture helper: allowlisted interfaces and operations"]
        end
        AG -->|Local authenticated IPC| HELP
        AG --> ART
        ART --> ENC
        ART -->|Protected readable input| WORK
    end
    RAW["Untrusted network traffic"] --> HELP
    UP["Untrusted imported capture"] --> ART
    B -->|HTTPS and user session| API
    AG -->|HTTPS and agent credential| CTRL
    AG -->|HTTPS summaries only| ING
```

The browser session and agent credential are different identities with different permissions. A bearer token that identifies an agent never authorizes user administration, exports, or commands against another agent.

### 4.3 User Authentication and Authorization

**Proposed browser mechanism:** an opaque server-side session identified by a `Secure`, `HttpOnly`, `SameSite=Strict` cookie. The server stores a digest of the session token, its user identity, expiry, and revocation status. Session IDs change on login and privilege changes. Proposed limits are 30 minutes of inactivity and 8 hours absolute lifetime; these are design defaults, not SRS values. Logout, account disabling, and password reset invalidate active sessions.

Passwords use Argon2id with a unique random salt and stored algorithm parameters. The initial proposed minimum is 19 MiB memory, two iterations, and one lane, following OWASP guidance [R3]; parameters must be profiled on the target machine and may be increased. Plain passwords are never persisted or logged.

SEC-REQ-03 fixes the lockout policy: five consecutive failed attempts for an existing account cause a 15-minute lock, enforced using persisted counters and timestamps. Successful authentication resets the failure counter. Invalid-account and invalid-password responses use the same public message. Additional per-source rate limits bound expensive hash work without replacing the required account lockout.

Every protected route applies authentication and server-side authorization. Only login and non-sensitive static assets are available before login. State-changing browser requests require a CSRF token and an allowed `Origin`; CORS is limited to the configured UI origin. Captured names, SSIDs, DNS values, and log messages are escaped as text, never interpreted as HTML.

| Operation | Operator | Admin | Agent identity |
|---|---|---|---|
| View summaries, alerts, history, inventory | Assigned agents only | All registered agents, proposed | Own reporting acknowledgement only |
| Start/stop capture; import; export | Assigned agents only | All agents, proposed inheritance of Operator abilities | Execute centrally authorized commands for itself |
| Register/revoke agents; manage users/access | Denied | Allowed | Enrollment/own credential exchange only |
| Change system capture policy | Denied | Allowed | Read and enforce its assigned policy |
| Submit summaries or acknowledge commands | Denied as a user operation | Denied as a user operation | Own agent only |
| Read central audit records | Denied, proposed | Allowed, proposed | Denied |

Agent access assignments are explicit; new Operators receive no agent access by default. The server checks the target agent on every session, alert, import, and export lookup, including nested resource IDs. A valid login alone does not grant access to arbitrary sessions. Admin inheritance of Operator abilities is a proposal because the SRS distinguishes the roles without explicitly defining inheritance.

### 4.4 Agent Enrollment and Credential Lifecycle

> **As built:** there is no separate enrollment step. `POST /api/v1/agents` (Admin only) returns the operational key once; the key format, SHA-256 digest storage, Bearer authentication and revocation match this section (DEV-13).

**Proposed choice: per-agent API keys over verified TLS** (AD-07). This selects one option already allowed by FR-18/SEC-REQ-06; client certificates remain an alternative if the team requires them.

1. An authenticated Admin creates a pending agent record and obtains a one-use enrollment secret with a proposed ten-minute expiry. The enrollment secret is bound to that pending identity.
2. The administrator installs the secret on the intended host through a local setup command. It is supplied through protected input, not a command-line argument that enters shell history.
3. The host enrolls over HTTPS. The central service atomically consumes the secret and issues a unique operational key. The key contains a non-secret lookup identifier and at least 256 bits of cryptographically random secret material.
4. The credential table stores the key identifier and a SHA-256 digest of the random secret. A separate encrypted delivery-response cache may retain a recoverable issued key for at most ten minutes to retry an interrupted enrollment/rotation response; it is erased after that delivery window. This is distinct from human password storage, which requires a slow password hash. Comparison uses a constant-time primitive. The cache's service encryption key is provisioned outside the database and does not unlock capture artifacts.
5. The agent stores its operational key in the OS secret store where available, otherwise a service-account-only configuration file. Neither enrollment secrets nor operational keys enter browser persistent storage, source control, URLs, logs, or summary payloads.

Requests present the key in an authorization header. The authenticated key determines `agent_id`; a claimed body identity must match it. Revoked, expired, unknown, or malformed credentials are rejected before reports or command acknowledgements are written.

Rotation issues a replacement key through an Admin-authorized workflow, with a proposed five-minute overlap for delivery. Explicit revocation has no grace period. Credential validity is checked per request; any authorization cache must be invalidated on revocation. Offline local captures may continue, but a revoked agent cannot retrieve commands or submit reports.

An accepted command contains an immutable command ID, target agent, initiating user, authorized action, resource identifiers, issue time, and expiry. The agent accepts commands only from its configured, TLS-verified central service, validates the target and action, and persists consumed IDs to prevent repeated execution. Acknowledgements report actual outcomes; they do not turn an expired or rejected command into success.

### 4.5 Transport and Management Isolation

All browser and agent connections require HTTPS with TLS 1.2 or newer; TLS 1.3 is preferred where supported. Certificates are verified against the deployment's trusted CA and configured hostname. Self-signed/private-CA deployments require explicit trust installation; disabling verification is not a supported deployment mode. Plain HTTP listeners are disabled by default, consistent with SEC-REQ-02.

The management listener binds to one explicitly configured address. Wildcard bindings (`0.0.0.0`, `::`) are rejected. On a host that also runs an agent, startup and capture-start validation resolve the address to a local interface and reject overlap with interfaces selected for capture. A configuration change must repeat the check. Where the OS/topology cannot establish that separation, live capture is disabled until the configuration is corrected; offline import remains available.

For a remote agent, the central service cannot independently prove the agent's physical interface topology. Each agent enforces its local configuration and reports interface identities/capabilities. Deployments use a dedicated management interface or network path; a process that must send control traffic on the same interface it promises to use passively does not satisfy the intended isolation. Operators cannot override this check through a capture request. OI-06 remains a deployment/SRS review point.

### 4.6 Artifact Encryption and Key Lifecycle

> **As built:** not implemented. Captures and Zeek logs are stored unencrypted; STC-01 is recorded as Fail (DEV-14).

**Proposed mechanism:** AES-256-GCM authenticated encryption using a maintained cryptographic library, with envelope encryption as described in OWASP's storage guidance [R4]. The Operator supplies an artifact passphrase locally on the owning agent. This passphrase is separate from the dashboard password and is never sent to or persisted by the central service.

The artifact service derives a 256-bit key-encryption key using Argon2id and a random salt. A cryptographically random data-encryption key is generated per session, wrapped by the derived key, and stored only in wrapped form. The manifest records format version, KDF parameters, salt, wrapped key, and integrity metadata; none of these requires storing the passphrase. Exact binary layout is deferred to Section 6.

Each artifact is an append-only sequence of independently authenticated encrypted chunks. Chunks use unique 96-bit GCM nonces under a given key; the proposed construction uses an artifact-specific derived key and a monotonically increasing chunk index, with a defined overflow check. Authenticated associated data binds session ID, artifact ID, format version, and chunk index to each chunk. An interrupted artifact is never resumed under a reset nonce sequence; a new artifact/key context is allocated. Library and format review must confirm the derivation and nonce rules before implementation.

Only complete PCAPNG blocks enter a chunk. The writer flushes complete authenticated chunks and records durable boundaries. Recovery verifies chunk tags in order and reconstructs readable PCAPNG from the last complete boundary. An incomplete tail is recorded as interrupted; a failed tag in a complete chunk is corruption and is not silently skipped. Flushed data and buffered data are distinguished in session status.

At rest, the encrypted container is not directly readable by ordinary PCAP tools. Decryption reconstructs a standards-readable PCAPNG stream. This interpretation reconciles encryption with recoverability, but the literal “readable PCAPNG on disk” wording in SRS Section 5.2 needs team confirmation (OI-04). No SRS text is changed by this document.

| Key state | Permitted behavior |
|---|---|
| Locked | Read non-sensitive session status; preserve artifacts; no capture/import requiring encryption, analysis, or decrypted export |
| Unlocked by local Operator | Use in-memory keys for authorized sessions and processing on that agent |
| Lock requested | Stop and flush active captures before erasing keys; close protected analyzer inputs; defer unfinished jobs |
| Agent restart | Return to locked state; reconcile metadata and preserve artifacts; resume protected processing only after unlock |
| Wrong passphrase / corrupt wrapped key | Return an explicit unlock error; no partial plaintext output |
| Forgotten passphrase | No automatic recovery unless a separately reviewed recovery-key design is added |

The proposed local-unlock workflow means a remote start can fail with `AGENT_LOCKED`. This is a deliberate key-management boundary, but adds a step to onboarding and must be checked against NFR-03's five-minute usability target. Python cannot guarantee erasure of all copies of a secret; use limited-lifetime worker processes and avoid claims of guaranteed memory zeroization.

### 4.7 Protected Analysis, Import, and Export

Analyzer input and output must not create persistent plaintext captures or Zeek logs. Preferred processing uses protected pipes or bounded in-memory staging, with immediate encryption of generated logs. If the selected Zeek invocation needs filesystem paths, use a private RAM-backed workspace with swap disabled/encrypted and access limited to the worker. Disk-backed temporary files are not an allowed fallback. Zeek compatibility, workspace sizing, and swap behavior remain prototype gates under OI-04, especially on Windows/macOS.

Imported files are checked for size, signature, supported link type, and structural validity. A controlled upload streams directly into encrypted storage; framework/proxy disk spooling must be disabled or encrypted. User filenames do not become storage paths. Analysis uses fixed executable paths and an argument list without a shell, approved scripts only, bounded time/resources, and no arbitrary user-supplied Zeek code. Imported packets are analyzed offline and are never replayed onto a network interface.

**Proposed export topology (AD-09): direct agent-to-browser HTTPS delivery on the management interface.** An authorized central request provisions a short-lived export grant on the owning agent. The agent validates an opaque one-use grant restricted to user, agent, session, and expiry, then streams an archive assembled from decrypted artifacts. Raw archives are not relayed or retained by the central service. Grants are sent in protected headers/POST bodies rather than URLs. Agents need a reachable, trusted HTTPS management endpoint for import/export; deployments with outbound-only agent connectivity require an alternative topology to be reviewed.

Direct import follows the same authorization boundary: the central service grants a scoped operation, the browser transfers to the chosen agent over HTTPS, and the agent validates access and input. Exact transfer endpoints, grant binding, interruption semantics, and browser download handling belong in Section 8. The agent's transfer endpoint is unprivileged and subject to the same interface-isolation checks as central management.

FR-15 delivers readable PCAPNG and logs to the authorized recipient. Once downloaded, protection on the user's device is outside agent-local artifact encryption. The UI identifies exports as containing sensitive traffic; that does not replace server-side access enforcement.

### 4.8 Privilege Separation, Metadata, and Audit

The capture helper receives only allowlisted interface identifiers and validated capture parameters over service-account-restricted local IPC. It cannot execute arbitrary shell commands, accept file paths from the browser, or modify users/credentials. The web service and analysis worker run without capture privileges. The exact `CAP_NET_RAW`/`CAP_NET_ADMIN` needs depend on the chosen adapter and mode and must be minimized per platform.

Capture files and derived logs remain encrypted. Local and central SQLite stores contain deliberately minimized structured metadata and summaries, not packet payloads or full Zeek logs. Queries do not return raw HTTP bodies, credentials, or arbitrary log content. MAC/IP identifiers can still be sensitive: store files and backups with service-account-only access, restrict API reads, and define retention. SEC-OBJ-01 protects these summaries through access controls and transport; full database encryption is not claimed by SEC-REQ-01's artifact design.

Audit entries record event ID, UTC time, user or agent identity, operation, target agent/session, correlation ID, and outcome. Required events include start/stop, export, and configuration changes; registration, revocation, access denial, import, and unlock outcomes are proposed additions. Passwords, passphrases, keys, grants, tokens, and packet payloads are excluded.

The central command service commits command intent and its audit entry together before accepting an operation. Agents persist execution outcomes locally and report them with stable IDs; central audit records distinguish requested, executed, failed, and outcome-unknown states. Export issuance and successful/failed transfer are separate events. If an audit intent cannot be stored, new audited actions fail before execution; agents can still perform protective automatic stop/flush on resource failure and report that outcome later.

Service-account-only audit files and restricted APIs reduce casual tampering. They do not provide cryptographic tamper-proof records against a host administrator; stronger tamper evidence is outside this initial proposal.

**Working-copy implementation note (20 Nov 2026):** The current branch adds SQLite audit events for `capture_started`, `capture_stopped`, `session_exported`, and `configuration_change` (user creation, agent registration and revocation). Admins retrieve them through `GET /api/v1/audit/events`. For artifacts, AES-256-GCM is applied after capture/import analysis completes; `PPS_AT_REST_KEY` is supplied as a 32-byte hexadecimal environment secret. This differs from the original passphrase-derived key design. Live capture and the analysis window still use temporary plaintext files, and pre-existing results are not automatically migrated, so SEC-REQ-01 is only partially addressed until streaming encryption and migration are completed. The added implementation tests still require execution on the target Windows environment.

### 4.9 Threat-to-Control Mapping

| Threat | Preventive/detective design | Residual issue / verification hook |
|---|---|---|
| Stolen login password or brute force | Argon2id, exact SRS lockout, bounded authentication work, expiring sessions | Lockout can be abused for denial of service; test fifth failure and timed unlock |
| Operator accesses another agent's session | Per-resource server-side agent assignment checks | Test nested IDs and export grants, not just UI visibility |
| Unregistered or impersonated agent | One-use enrollment, per-agent keys, verified TLS, revocation | Stolen active agent key allows forged own-agent reports until revoked |
| Replayed commands/reports | Immutable IDs, expiry, persisted command deduplication and report acknowledgements | Detailed idempotency rules remain in Section 8 |
| Capture/log theft or modification | Authenticated encrypted chunks, local unlock, permissions | Keys/traffic are exposed to a compromised unlocked host |
| Malformed PCAP or malicious captured text | Restricted workers, input limits, fixed scripts, output escaping | Parser dependencies need version pinning and updates |
| Privileged capture abuse | Restricted local helper and allowlisted passive operations | Monitor-mode setup and actual capabilities require platform testing |
| Management exposed on monitored interface | Explicit binding and overlap validation | Some single-interface deployments cannot satisfy the SRS |
| Secrets exposed by logging or files | Secret-redaction rules, protected provisioning, service-owned storage | Include diagnostics and proxy logs in leakage checks |
| Disk/CPU exhaustion | Bounded jobs, upload limits, storage checks, visible failures | Quantitative limits must fit NFR-01/02/06 |

These controls are proposed design obligations. They are not evidence that the product already meets the security requirements.

## 5. Requirements Traceability

### 5.1 Mapping Conventions

The tables map every numbered baseline requirement to responsible components and review/test evidence. Requirement descriptions are summaries; the SRS remains authoritative. Sections 6–9 provide detailed design proposals; Section 10 provides the verification and handoff strategy. “Open” means a known interpretation or feasibility issue remains; “proposed” means an architectural response is documented but not approved or verified. No row is a claim of implementation compliance.

Verification hooks guide the companion Test Plan without assigning test-case IDs or changing its ownership. Requirement IDs should be reused verbatim in that plan.

### 5.2 Functional Requirements

| SRS ID | Requirement summary | Responsible components | Design location | Verification hook / design status |
|---|---|---|---|---|
| FR-01 | Monitor-mode Wi-Fi capture where supported | A-02, A-03 | 3.3–3.5, 4.8; 6 | Supported adapter captures known 802.11 fixture; unavailable mode is explicit; proposed |
| FR-02 | BLE advertisements and scan responses | A-02–A-04 | 3.3, 3.7; 6 | Known BLE device observations persist with appropriate link representation; format open OI-02 |
| FR-03 | Promiscuous Ethernet capture | A-02, A-03 | 3.3–3.5, 4.8 | Controlled Ethernet frames captured; capture remains passive; proposed |
| FR-04 | Monotonic frame timestamps accurate within 1 ms | A-02–A-04, A-09 | 3.7; 6 | Compare with defined clock reference and epoch mapping; meaning/accuracy open OI-03 |
| FR-05 | Local PCAPNG, one file per session | A-02, A-09, D-03 | 3.3, 4.6 | Decrypted session artifact parses as PCAPNG; encrypted-container interpretation open OI-04 |
| FR-06 | PCAP/PCAPNG import through common pipeline | C-02, A-02, A-05, A-09 | 3.5, 4.7; 7–8 | Equivalent supported live/import fixtures yield comparable analysis; proposed |
| FR-07 | Zeek processing of completed sessions and required logs | A-05, A-06, A-09 | 3.5, 3.7, 4.7 | Applicable fixture generates expected logs; absent/unsupported protocols and logs explicitly reported; applicability open OI-02 |
| FR-08 | Custom ARP and rogue/evil-twin AP scripts | A-03–A-06 | 3.3, 3.7; 6 | Labelled attack and benign fixtures exercise each script; packet/event support open OI-02 |
| FR-09 | Configurable per-host/protocol rolling statistical anomalies | A-04, A-07 | 3.3, 3.5; 6 | Defined baseline, warm-up and threshold fixtures; source distinct from Zeek; algorithm open OI-08 |
| FR-10 | Every Zeek notice/anomaly becomes source/agent-labelled alert | A-05, A-07, A-10, C-05, C-01 | 3.3, 3.5, 4.9; 6–8 | Compare generated and ingested unique event sets, including retries; timing open OI-07 |
| FR-11 | Live dashboard refresh at least every 5 seconds | A-10, C-05, C-01 | 3.6 | Measure UI refresh separately from data age and stale-agent behavior; proposed |
| FR-12 | Independent per-interface, per-accessible-agent start/stop | C-02–C-04, A-01–A-03 | 3.5–3.6, 4.3–4.4 | Concurrent independent sessions; unauthorized targets and occupied interfaces rejected; proposed |
| FR-13 | Metadata retained for ≥50 latest sessions per agent | D-01, D-02, C-05 | 3.3, 6.5 | Create >50 sessions; metadata survives rotation/restart per agent; proposed |
| FR-14 | Protocol/address/time/agent filtering | C-01, C-02, C-05 | 3.3, 4.3; 8 | Combined filters return correct authorized subset and stable pagination; proposed |
| FR-15 | One archive containing session PCAPNG and logs | C-02–C-04, A-09 | 3.5, 4.7; 7–8 | Authorized archive opens with readable artifacts; raw transfer remains agent-local; topology open OI-05 |
| FR-16 | Unique MAC/BLE device inventory and recognized OUI lookup | A-04, A-08, C-05 | 3.3, 3.5; 6 | Known/unknown/randomized addresses handled without invented vendor matches; proposed |
| FR-17 | Probable cross-interface correlation by vendor/time | A-08, C-01, C-05 | 3.3, 3.7; 6 | Positive/negative fixtures show evidence and probable label; clock/address limitations open OI-03 |
| FR-18 | Admin registration with unique issued credential | C-03, C-04, A-01 | 4.3–4.4; 7–8 | Admin enrolls agent once; expired/reused enrollment secret and Operator attempt rejected; proposal AD-07 |
| FR-19 | Unified authenticated multi-agent views with drill-down | C-03–C-05, A-10, C-01 | 3.1, 3.3, 4.3–4.4 | Multiple agents remain attributable and scoped; revoked/unknown agent cannot contribute; proposed |
| FR-20 | Authenticate before control/config/export | C-02, C-03, A-01, A-09 | 4.3, 4.7 | Unauthenticated and expired sessions denied across central and transfer endpoints; proposed |

### 5.3 Nonfunctional Requirements

| SRS ID | Required outcome | Architectural response / components | Verification hook / unresolved condition |
|---|---|---|---|
| NFR-01 | 50 Mbps; ≤1% frame loss; ten minutes | Isolated capture pipeline, bounded analysis work; A-02–A-05; 3.6 | Controlled sender/capture counts with specified hardware; encryption overhead included; unverified |
| NFR-02 | Eight hours at ≤5 Mbps average within 64 GB before rotation | Artifact accounting and retention; A-09, D-02/D-03; 3.6, 4.6, 6.5 | Eight-hour storage run including logs/metadata; at 5 Mbps packet bytes alone are ~18 GB; proposed budget/retention requires measurement |
| NFR-03 | First session/import and stats within five minutes without documentation | Guided capability/unlock/import UI; C-01, A-02; 4.6 | First-time user test including required setup/unlock; local unlock may affect target |
| NFR-04 | Independently deployable major components; ≥70% statement coverage each | Package/process contracts; 3.3, 3.6, 6.1, 10.3 | Install/run each proposed package and measure its coverage; no aggregate-only substitute |
| NFR-05 | Four hours without manual restart | Durable session/job/outbox state; A-01, A-05, A-10; 3.6 | Four-hour unattended run with specified workload; restart recovery is additional evidence, not a substitute |
| NFR-06 | ≤500 MB idle RAM; ≤1 CPU core sustained typical load | Bounded workers/buffers; 3.6, 4.7 | Measure all agent child processes, including Zeek/helper; define typical load and CPU normalization; unverified |
| NFR-07 | ≥10 agents; refresh not worse than ten seconds | Batched summaries, central indexes; A-10, C-05; 3.6 | Ten active authenticated agents with stated workload; retain FR-11's normal five-second refresh target |
| NFR-08 | Chrome/Firefox/Edge down to 360 px | Browser UI; C-01; 3.3, 6.6, 10.3 | Responsive login, dashboard, history, alerts, controls and administration checks; unverified |

### 5.4 Security Objectives and Requirements

| SRS ID | Objective / requirement | Responsible components and design | Verification hook |
|---|---|---|---|
| SEC-OBJ-01 | Protect traffic and logs at rest/in transit | A-09, C-02/C-03, A-10; 4.5–4.8 | Encryption, transport, authorized reads, secret leakage, and metadata-access review |
| SEC-OBJ-02 | Authenticated and authorized configuration/control | C-02–C-04, A-01/A-09; 4.3–4.4, 4.8 | Role, target-resource, session expiry, and audit checks |
| SEC-OBJ-03 | Avoid becoming a path into monitored networks | A-03/A-05, C-02; 4.5, 4.7–4.9 | Management isolation, passive-operation restrictions, parser isolation; host-compromise residual risk |
| SEC-OBJ-04 | Only trusted registered agents contribute | C-03–C-05, A-10; 4.4 | Unknown/revoked keys, spoofed body identity, duplicate/replayed reports |
| SEC-REQ-01 | AES-256 artifacts; key derived from Operator passphrase; no plaintext storage | A-09, D-03; 4.6–4.7 | Disk/temp/log inspection, wrong key, tampered chunks, crash recovery; OI-04 unresolved |
| SEC-REQ-02 | TLS ≥1.2 on both links; HTTP disabled by default | C-02–C-05, A-01/A-10; 4.5 | HTTP refusal, TLS version floor, invalid/untrusted certificate rejection |
| SEC-REQ-03 | Argon2 login; lock 15 minutes after five failures | C-03; 4.3 | Inspect encoded hash parameters; fifth failed attempt locks; restart does not clear lock |
| SEC-REQ-04 | Explicit management address; never captured interface | C-02, A-01/A-03; 4.5 | Wildcard/overlap rejected at startup and capture start; topology open OI-06 |
| SEC-REQ-05 | Audit who/when for start/stop/export/config | C-06, C-04, A-01/A-10; 4.8 | Intent and outcome correlation, outage replay, storage failure, and secret exclusion |
| SEC-REQ-06 | Per-agent key/certificate; reject untrusted agents | C-03–C-05, A-01/A-10; 4.4 | Enrollment uniqueness, revoked keys, mismatched identity, and no unauthorized database writes |

### 5.5 Unnumbered Baseline Constraints

Labels below are local traceability labels, not new SRS requirement IDs.

| Local label / SRS source | Constraint | Design location / review evidence |
|---|---|---|
| UC-01 — 1.4, 2.5 | Authorized use; passive capture; no injection/key cracking | 1.3, 4.7–4.8; verify available helper operations and no offline replay to NIC |
| UC-02 — 2.5 | Raw capture stays on agent; central receives summaries/log data | 3.3, 3.5, 4.7–4.8; inspect report fields and transfer route; OI-05 |
| UC-03 — 2.4, 2.7 | Linux primary; Windows/macOS import/dashboard; no federation | 1.3, 3.4; supported-platform matrix and topology review |
| UC-04 — 5.2 | Never silently lose session; flushed capture survives agent kill | 4.6, 4.8; kill writer at varied boundaries, verify reconstructed file and interruption status; OI-04 |
| UC-05 — 5.5 | Admin-only registration/users/policy; Operators run/view/export | 4.3; deny by default and enforce route/resource permissions |
| UC-06 — 2.5 | Open-source, license-compatible dependencies | Dependency inventory and license review in 10.4; actual dependency/packaging review remains unperformed |
| UC-07 — 2.6 | Operator quick-start and one-page Admin guide in repo | Documentation handoff in 10.4; guides are future implementation deliverables, not supplied by this design document |
| UC-08 — 3.1, 3.4 | Browser UI, login-first access, authenticated HTTPS communications | 3.3–3.4, 4.3–4.5; test direct route access as well as navigation |

### 5.6 Coverage and Review Boundary

The mapping includes all 20 functional requirements, eight nonfunctional requirements, four security objectives, six security requirements, and the material unnumbered constraints above. Inclusion establishes traceability, not feasibility or acceptance. OI-02–OI-06 affect mandatory requirements and require explicit disposition; assigning a component does not close them. Sections 6–9 supply the detailed proposals; Section 10 identifies the evidence and review conditions needed to accept them.

## 6. Detailed Component and Data Design

### 6.1 Package Boundaries and Internal Contracts

> **As built:** one installable project (`pyproject.toml`) containing `pps_central`, `pps_agent`, `pps_capture`, `pps_analysis` and `pps_contracts`; the UI is a static page inside `pps_central` (DEV-01).

The following are proposed independently installable major packages, with a common versioned schema library. One host may run several packages. A package is not required to become a separately network-addressable microservice.

| Package | Components | Execution and contract |
|---|---|---|
| `pps-central` | C-02–C-06, D-01 | FastAPI service; central browser/agent APIs in Section 8 |
| `pps-ui` | C-01 | Static build served by central or an explicitly configured HTTPS origin; calls the same API |
| `pps-agent` | A-01, A-02, A-04, A-08–A-10, D-02/D-03 | Coordinator and transfer service; durable session/job orchestration; local unlock CLI |
| `pps-capture` | A-03 | Restricted helper executable with a common adapter interface and local IPC |
| `pps-analysis` | A-05–A-07 | Unprivileged worker; separately invocable job runner; installed Zeek dependency |
| `pps-contracts` | Shared schemas/enums | Versioned data models with no capture or web runtime dependency |

Each major package's owned source is subject to NFR-04's ≥70% statement coverage. External Zeek/tool source is not counted as PPS source. Independent package deployment requires installed dependencies and an explicit documented contract; it does not mean a disconnected package must reproduce the entire product.

| Internal interface | Operations and guarantees |
|---|---|
| Capture adapter | `capabilities()`, `start(session_id, interface_id, options)`, `stop(session_id)`, observation/frame stream; no arbitrary executable/path arguments |
| Artifact service | `create(session_id, kind)`, `append_complete_blocks()`, `seal()`, `open_verified_stream()`, `recover()`; locked keys prevent protected I/O |
| Analysis worker | `run(job_id, input_manifest, config_version)` for closed captures; long-lived anomaly instance consumes live metric buckets through local versioned IPC; result contains per-analyzer outcome and artifact references |
| Anomaly engine | `observe(metric_bucket)`, `checkpoint()`, `restore(config_version)`; deterministic ordered event-time processing |
| Inventory service | `observe(address_evidence)`, `probable_matches(window)`; never promotes a heuristic match to confirmed identity |
| Reporting client | `enqueue(event)`, `deliver(batch)`, `ack(batch_id)`; commit to local outbox before delivery; no raw artifacts |

Contracts return typed outcomes and stable codes, not uncaught dependency exceptions. Internal schemas carry `schema_version`, agent/session IDs, UTC event time, and correlation IDs. Package compatibility is validated at startup.

### 6.2 Data Ownership and Logical Schema

IDs are opaque UUIDs. Agent-local objects have central composite uniqueness `(agent_id, object_id)` so an agent cannot overwrite another agent's object. Times are UTC with explicit units; public APIs use RFC 3339 strings. SQLite stores timestamps as integer microseconds. Booleans, state enums, and foreign keys have explicit constraints; migrations run before services accept work.

| Entity | Owner | Key fields and constraints |
|---|---|---|
| User | Central | `user_id`, unique normalized login, password hash, role, enabled, failures, locked-until, permission-version |
| UserSession | Central | token digest, user FK, issued/last-used/absolute-expiry, revoked; no raw session token |
| Agent | Central | `agent_id`, display name, enrollment state, management origin, last contact, capabilities/version |
| AgentCredential | Central | unique key ID, secret digest, agent FK, issued/expiry/revoked; enrollment secrets stored as digests too |
| AgentAccess | Central | unique `(user_id, agent_id)` assignment; explicit authorized scopes |
| Command | Central; mirrored locally | command ID, target agent, actor, action, JSON arguments, issue/expiry, state, stable result, request digest |
| Session | Agent; summary mirrored centrally | session ID, mode (`live`/`import`), interface FK or null, capture state, start/end, policy/config version, counters, artifact status |
| Interface | Agent; capability snapshot centrally | stable host identifier, adapter type, supported modes/link types, management overlap flag; display name is not an OS command |
| Artifact | Agent only | artifact ID, session FK, kind, encrypted path, manifest version, last durable chunk, seal state, exported name; path never exposed as API input |
| AnalysisJob | Agent; status centrally | job ID, session FK, config/input version, state, attempt, analyzer outcomes; unique execution generation |
| MetricBucket | Agent; selected summaries centrally | session, event-time bucket, protocol, host/direction key, packets/bytes, observation completeness; unique bucket key |
| Alert | Agent; authorized summary centrally | stable alert ID, session, source, rule, event-time, severity, redacted evidence, analysis generation; unique ID |
| DeviceObservation | Agent; inventory summary centrally | address/type, interface/session, first/last seen, vendor lookup version, randomization flag |
| ProbableMatch | Agent; summary centrally | two observation identities, evidence, overlap, method/config version, `confidence_label=probable` |
| OutboxBatch | Agent | immutable batch ID, durable payload, payload digest, retry state; retained until acknowledged |
| ReceivedBatch | Central | unique `(agent_id, batch_id)`, payload digest, received time; committed with ingested data |
| TransferGrant | Central; short-lived agent exchange state | token digest, user, agent, operation/session, expiry, claim state; no passphrase |
| AuditEvent | Central; pending outcomes locally | event ID, actor, target, event-time, outcome, correlation ID; unique source/event identity |

```mermaid
erDiagram
    USER ||--o{ USER_SESSION : authenticates
    USER ||--o{ AGENT_ACCESS : receives
    AGENT ||--o{ AGENT_ACCESS : permits
    AGENT ||--o{ AGENT_CREDENTIAL : uses
    AGENT ||--o{ COMMAND : receives
    AGENT ||--o{ SESSION : owns
    SESSION ||--o{ ARTIFACT : stores_locally
    SESSION ||--o{ ANALYSIS_JOB : analyzes
    SESSION ||--o{ METRIC_BUCKET : summarizes
    SESSION ||--o{ ALERT : produces
    SESSION ||--o{ DEVICE_OBSERVATION : observes
    AGENT ||--o{ RECEIVED_BATCH : reports
```

This is a logical relationship view across stores, not a single shared database. A central Session row contains a summary and availability information, not an Artifact path or encryption key. Device correlations do not merge original observations or rewrite their addresses.

Indexes cover agent/session time ordering; alerts by `(agent_id, session_id, event_time, alert_id)`; metrics by protocol/address/time; commands by target/state/expiry; and outbox retry order. SQLite uses local WAL mode, foreign-key enforcement, short write transactions, a bounded busy timeout, and one application write dispatcher per store. Database migrations and backups must preserve encryption manifests and metadata associations.

### 6.3 Session, Command, and Job States

Capture completion and analysis completion are independent dimensions. “Session completed” means capture/import persistence has closed successfully, not that all detectors succeeded.

```mermaid
stateDiagram-v2
    [*] --> CREATED
    CREATED --> STARTING: live start validated
    STARTING --> CAPTURING: helper and writer ready
    STARTING --> FAILED: preflight or adapter failure
    CAPTURING --> STOPPING: stop or protective shutdown
    STOPPING --> COMPLETED: flush and seal successful
    STOPPING --> INTERRUPTED: durable prefix only
    CAPTURING --> INTERRUPTED: crash or unrecoverable write failure
    CREATED --> IMPORTING: transfer opened
    IMPORTING --> COMPLETED: valid input converted and sealed
    IMPORTING --> FAILED: invalid or incomplete input
    CREATED --> FAILED: invalid request or prerequisites
    COMPLETED --> [*]
    INTERRUPTED --> [*]
    FAILED --> [*]
```

Terminal capture states are immutable. A recovered prefix of an interrupted session can be analyzed by an explicitly labelled recovery job without changing `INTERRUPTED` to `COMPLETED`. Initial analysis status is `NOT_STARTED`, followed by `QUEUED → RUNNING → SUCCEEDED | PARTIAL | FAILED`; locked jobs enter `WAITING_FOR_UNLOCK`. Unsupported analyzers are recorded per analyzer and cause `PARTIAL` where another analyzer succeeds. Zero applicable analyzers does not become success.

Commands follow `PENDING → ACCEPTED → SUCCEEDED | FAILED`, or `PENDING → EXPIRED`. Acceptance means the agent durably recorded the command. A start succeeds only after helper/writer readiness; a stop succeeds only after flush/seal. A lost acknowledgement is shown centrally as pending reconciliation rather than inferred failure/success. Import grant provisioning succeeds separately from upload and analysis.

The agent transactionally reserves an interface before starting; a partial unique constraint permits at most one live owner in `STARTING`, `CAPTURING`, or `STOPPING`. Different interfaces remain independently controllable. Analysis jobs acquire an explicit lease; a single worker is the initial default. Start/stop races are serialized by session version checks. A stop for the same terminal session returns its recorded outcome, without starting a new capture or analysis job.

### 6.4 Observation, Time, and Detector Design

> **As built:** the anomaly detector (`src/pps_analysis/anomaly.py`) runs after Zeek on each completed or imported session, not continuously (DEV-15). It uses 10-second buckets per (host, protocol), a window of the previous 30 buckets and a 3 standard deviation threshold, all configurable, instead of the 1-second buckets and 60-bucket window proposed in AD-11. The recorder uses `time.perf_counter_ns()` for timestamps (DEV-08).

**Normalized observation:** `{session_id, interface_id, event_time_utc, monotonic_elapsed_ns?, timestamp_origin, clock_quality, address_type, source_address?, destination_address?, protocol, length_bytes, evidence}`. Fields not meaningful to a link type are null rather than invented. Length means captured frame bytes; export manifests separately record original length and truncation where available. Encrypted Wi-Fi payloads may not reveal application protocols.

Live frames preserve capture-source UTC timestamps when available, plus a local monotonic receive offset. PCAPNG encodes epoch-based packet times; imported records retain original timestamp resolution and have no fabricated monotonic time. An offset/synchronization status describes clock quality. Neither nanosecond fields nor clock resolution proves FR-04's 1 ms accuracy. Cross-agent event ordering is uncertain where clock quality is insufficient; OI-03 remains open.

**Proposed anomaly algorithm (AD-11):** one-second event-time buckets, a rolling window of 60 complete buckets per `(agent, interface, host address, protocol, direction)`, and at least 30 prior buckets before evaluation. Metrics are packet count and captured byte count. For live input, evaluate a closed bucket against prior buckets before appending it. Default threshold is `k=3`; window, minimum samples, and threshold are configurable under Admin capture policy.

For prior values `x₁…xₙ`, use sample mean `μ = Σxᵢ/n` and sample deviation `s = sqrt(Σ(xᵢ−μ)²/(n−1))`. Raise an anomaly when `|x−μ| > k·s`. If `s=0`, a changed value produces `baseline_constant_deviation`; an unchanged value does not alert. Cold-start state produces `insufficient_baseline`, not an anomaly. This special case is recorded in evidence for threshold tuning under OI-08.

Known keys receive explicit zero buckets while their capture interface is active; unknown/not-yet-seen hosts do not. Gaps, drops, and out-of-order windows are marked incomplete and excluded from baseline updates. Offline analysis orders observations by recorded event time using bounded encrypted spill storage if necessary; unsupported ordering/resource needs return an explicit failure. It uses the same algorithm and tags alerts `mode=offline`, never replay wall-clock speed. Baselines are session-local initially; checkpoints include config version and last processed bucket to prevent duplicate alerts on worker restart. Session-local scope and constant-baseline handling are proposals for review.

**Zeek/custom detectors:** a version-pinned runner executes approved scripts after session closure. Zeek 6.0.9 documentation lists ARP request/reply events and IEEE 802.11/radio analyzers [R7]. This supports an ARP script design, but analyzer availability alone does not establish SSID/BSSID management-frame events or BLE support.

- ARP script: maintain observed IPv4-to-MAC bindings in a configurable proposed 60-second window; a conflicting sender binding raises an `arp_binding_conflict` notice with both observations. Benign failover/proxy ARP can trigger it; label it suspected behavior.
- AP script: compare observed SSID/BSSID pairs with an Admin-approved allowlist; unexpected BSSID for a known SSID raises `unexpected_bssid`. Do not silently trust a first-seen AP as an approved baseline. The path that provides management-frame evidence to the custom Zeek script is a prototype gate: an approved normalized sidecar input may be needed. It must be demonstrated as a Zeek-script detection to meet FR-08.
- Required log manifest: track `conn.log`, `dns.log`, `http.log`, `notice.log` as `generated`, `empty_valid`, `not_applicable`, or `failed`. Explicit empty outputs may be created only after successful applicable analysis with zero events; never create fake successful logs after analyzer failure. FR-07's unconditional wording for non-IP/BLE input needs review under OI-02.

**Inventory/correlation:** normalize address syntax, retain BLE public/random address type, and use a versioned local OUI dataset only for addresses for which a manufacturer lookup is meaningful. Unknown/private/randomized addresses retain unknown vendor. A probable cross-interface match requires recognized vendor equality and overlapping first/last-seen intervals on the same agent; cross-agent candidates additionally require adequate clock quality. Store the contributing evidence, method version, and `probable` label. Vendor equality is weak evidence, so original records remain distinct.

### 6.5 Artifact Layout and Retention

The proposed encrypted artifact format `PPSENC/1` comprises an authenticated header, ordered chunk records, and an optional authenticated seal/footer. The header contains session/artifact identity, content type, KDF/version data, wrapped session key reference, and nonce/key-derivation context. Each chunk contains its index, ciphertext length, ciphertext, and GCM tag. Reader-side length and chunk-count bounds precede allocation. Header and ordering tampering are authenticated, not trusted from plaintext metadata alone.

Capture plaintext is a PCAPNG section with interface descriptions and complete packet blocks. Imported PCAP is converted to PCAPNG while preserving known link types, timestamp resolution, and packet metadata. Initial proposed chunk bound is 1 MiB; flush after one second or reaching the bound. A chunk must accommodate a complete bounded block. Durable status advances only after OS durability operations complete; SQLite metadata is reconciled with verified chunks if a crash falls between file sync and metadata commit.

Per-artifact subkeys derive from the session key with a maintained HKDF implementation and versioned artifact context. Chunk-index nonces never repeat under an artifact subkey. Manifest, header and footer authenticity are checked before export. This specifies a candidate format, not a reviewed cryptographic implementation; test vectors and a protected Zeek I/O prototype are required before freezing it.

Capture uses one logical artifact per session. Rotation means retiring sealed session artifacts, not discarding an active session's prefix. Retain metadata for at least the latest 50 sessions per agent even if their raw artifacts are retired; views show `artifacts_expired` explicitly. Oldest eligible sealed/unpinned artifacts are removed only by configured retention policy, with an audit record. Active uploads, exports, captures, and analysis jobs pin their artifacts.

A proposed 64 GB per-agent data budget reserves 1 GB for emergency flush/control metadata. Eight-hour sessions at ≤5 Mbps must fit before rotation for NFR-02; this requires measurements including logs, encryption, and encrypted sort staging. If space cannot be reclaimed without violating protected retention, reject new jobs and stop/flush active capture with a visible resource error. Never delete a pinned artifact to conceal disk exhaustion. Summary/outbox storage counts toward the same budget.

### 6.6 Reporting and UI Behavior

Every two seconds the agent proposes a bounded batch of cumulative counters, session state versions, inventory changes, and uniquely identified alerts. Central storage applies cumulative values only if their source version is newer; retries cannot add packet totals again. An immutable batch is retained in the local outbox until acknowledged. Central receipt and content updates commit in one transaction.

The browser polls every five seconds and displays both latest source event-time and last central receipt-time. A proposed 15-second contact timeout marks an agent stale; it does not terminate that agent's session. Queued commands, active capture, waiting-for-unlock, analyzing, partial analysis, and missing artifacts have separate visible states. Zeek notices appear after final analysis; live counters/anomalies continue independently. Fleet totals mean observed counts, not unique network packets: overlapping agents may observe the same traffic.

Views adapt to 360 px: stacked cards, accessible status text, scrollable tables with retained key labels, and separate confirmation/status feedback for capture actions. Empty, loading, unavailable, access-denied, and stale states must remain distinguishable. No UI feature bypasses the API authorization checks.

## 7. UML Interaction Design

The Mermaid sequence diagrams use actors, lifelines, calls/returns, and alternative/loop fragments [R5]. Messages correspond to the contracts in Section 8. All flows assume configured trusted HTTPS origins; authorization and prerequisite failures are explicit.

### 7.1 SD-01 — Authenticated Live Capture Start and Stop

> **As built:** the central service starts and stops the capture directly through `CaptureManager`; there is no command record or agent polling (DEV-03).

**Preconditions:** user logged in; assigned agent enrolled, locally unlocked, and supports the selected interface. **Success:** capture closes durably; final analysis is queued; UI distinguishes capture completion from analysis.

```mermaid
sequenceDiagram
    autonumber
    actor O as Operator
    participant UI as Browser
    participant API as Central API
    participant DB as Central Store
    participant A as Agent Coordinator
    participant H as Capture Helper
    participant F as Artifact Service
    O->>UI: Start selected interface
    UI->>API: POST agent session (cookie, CSRF, idempotency key)
    API->>API: Authenticate and authorize target agent
    alt Invalid identity or target permission
        API-->>UI: 401 or 404 problem response
    else Authorized
        API->>DB: Commit command intent and audit
        API-->>UI: 202 with command and session IDs
        A->>API: GET own pending commands (agent key)
        API-->>A: Start command
        A->>A: Persist command and validate prerequisites
        alt Locked, occupied, or management overlap
            A->>API: POST FAILED acknowledgement with stable code
            API-->>UI: Failure visible on next status poll
        else Ready
            A->>F: Create encrypted session artifact
            A->>H: Start capture with reserved interface
            H-->>A: Capture ready
            A->>API: POST SUCCEEDED acknowledgement
            loop While capturing
                H->>F: Complete PCAPNG blocks through capture service
                F->>F: Encrypt and durably flush chunks
                A->>API: POST summary batch
                API-->>A: Durable batch acknowledgement
                UI->>API: GET authorized live summary
                API-->>UI: Counters, state, source freshness
            end
            O->>UI: Stop session
            UI->>API: POST stop command
            API->>DB: Commit stop intent and audit
            API-->>UI: 202 command reference
            A->>API: GET own pending commands
            API-->>A: Stop command
            A->>H: Stop acquisition
            H-->>A: Final frames and counters
            A->>F: Flush and seal artifact
            F-->>A: Durable artifact outcome
            A->>A: Persist COMPLETED and queue analysis
            A->>API: POST stop outcome and session summary
            Note over UI,A: Capture complete, analysis may still be queued or running
        end
    end
```

Post-acceptance helper/write failure follows Section 9 and reports `FAILED` or `INTERRUPTED`; it does not emit the successful closure messages shown in the main path. A repeated HTTP request returns the original command, and a repeated delivered command returns its persisted result.

### 7.2 SD-02 — Offline Import, Analysis, and Alert Reporting

> **As built:** the file is imported on the agent host with `pps-agent import`, and results reach central through `pps-agent report` (DEV-04, DEV-02).

**Preconditions:** authorized user; reachable agent transfer origin; locally unlocked agent. **Success:** validated import is sealed, applicable analysis finishes, and results appear with agent/session provenance.

```mermaid
sequenceDiagram
    autonumber
    actor O as Operator
    participant UI as Browser
    participant C as Central API
    participant A as Agent Transfer Service
    participant F as Artifact Service
    participant W as Analysis Worker
    participant Z as Zeek and Custom Scripts
    O->>UI: Select PCAP or PCAPNG
    UI->>C: POST import request (agent and metadata only)
    C->>C: Authorize and commit import command and audit
    C-->>UI: 202 command and session IDs
    A->>C: Poll and accept import command
    A->>A: Validate unlock, capacity, and capabilities
    A->>C: Acknowledge transfer readiness
    UI->>C: POST transfer grant for import session
    C-->>UI: 201 short-lived one-use grant and agent origin
    UI->>A: POST transfer exchange (grant, browser Origin)
    A->>C: POST claim grant (own agent key)
    C->>C: Recheck user access and atomically consume grant
    C-->>A: Scoped transfer authorization
    A-->>UI: 201 agent transfer ID and token
    UI->>A: PUT capture stream (transfer token)
    A->>F: Encrypt upload and validate bounded input
    alt Invalid or interrupted import
        A->>A: Persist FAILED import and audit outcome
        A-->>UI: Problem response, no analysis queued
    else Valid supported capture
        F-->>A: Converted PCAPNG sealed
        A->>A: Persist COMPLETED, queue analysis job
        A-->>UI: 202 analysis queued
        A->>W: Execute immutable session job
        W->>F: Open protected readable stream
        F-->>W: Verified input
        W->>Z: Run applicable approved scripts
        alt Analyzer succeeds
            Z-->>W: Structured logs and notices
            W->>F: Encrypt logs immediately
            W->>W: Commit results and alert outbox
        else Unsupported analyzer or execution failure
            Z-->>W: Explicit analyzer outcome
            W->>W: Persist PARTIAL or FAILED analysis
        end
        Note over W,F: Offline anomaly windows use recorded packet times
        A->>C: POST durable summary and alert batch
        C-->>A: Batch acknowledgement
        UI->>C: GET session and alerts
        C-->>UI: Analysis outcomes and source-labelled results
    end
```

Uploaded packet bytes never enter the central import request. A valid upload does not guarantee analysis success; the status endpoint exposes both dimensions. BLE or unsupported link formats cannot be labelled successful Zeek analysis by creating empty log files.

### 7.3 SD-03 — Authorized Agent-Local Export

**Preconditions:** user has session access; artifact retained and unlocked; agent reachable; capture terminal and required export inputs ready. **Success:** one readable archive is streamed to the authorized browser, with no central raw archive.

```mermaid
sequenceDiagram
    autonumber
    actor O as Operator
    participant UI as Browser
    participant C as Central API
    participant A as Agent Transfer Service
    participant F as Artifact Service
    O->>UI: Export session
    UI->>C: POST export grant request
    C->>C: Authorize session and record export intent
    C-->>UI: 201 grant and allowlisted agent origin
    UI->>A: POST transfer exchange (grant in body)
    A->>C: POST claim grant (agent key)
    C->>C: Recheck active user/access and consume grant
    alt Expired, revoked, or wrong target
        C-->>A: 401, 403, or 410 problem
        A-->>UI: Transfer denied
    else Authorized
        C-->>A: Scoped export authorization
        A->>F: Check seal, integrity, keys, and artifact pin
        alt Locked, expired artifacts, or analysis not ready
            F-->>A: Stable prerequisite error
            A-->>UI: Problem response, request new grant after resolution
        else Ready
            A-->>UI: 201 one-use transfer token
            UI->>A: POST transfer download (token header)
            A->>F: Verified decrypt and stream archive
            F-->>UI: PCAPNG, logs, manifest in archive
            A->>C: Report completion or aborted-transfer audit outcome
            Note over UI,A: Server completion means bytes sent, not browser filesystem persistence
        end
    end
```

The browser performs a header-authenticated fetch and streams the response to a supported download mechanism. A normal URL-only hyperlink cannot supply the required transfer header. Large streaming download support across all three browsers is a feasibility gate under OI-05; buffering an eight-hour capture wholly in browser memory is not an acceptable default.

## 8. API Design

### 8.1 Common Contract

All proposed routes use `/api/v1`, HTTPS, UTF-8 JSON except capture/archive streams, and an explicit schema version for agent messages. UUID path IDs are opaque. Authorization follows Section 4. Unknown fields in mutation payloads are rejected; additional documented response fields may be ignored by compatible clients. A future breaking contract uses a new major API version.

Browser mutations use session cookie + CSRF header + allowed Origin. Agent calls use `Authorization: Bearer <agent-key>`. Transfer calls use their scoped token; no user password or passphrase is an API field. Responses containing secrets include `Cache-Control: no-store`. Proxy/body limits cover compressed and expanded sizes; content types and size limits are validated before expensive processing.

Mutation requests that create commands, registrations, grants, or jobs require an `Idempotency-Key` UUID. Scope is identity + method + route + key. Persist the canonical request digest and result atomically; an identical replay returns the original result, a changed payload returns `409 IDEMPOTENCY_CONFLICT`. Authentication and current authorization are rechecked before returning even an old result. Command mappings survive for the lifetime of command metadata; ephemeral grant/token responses are replayable only until expiry and are stored encrypted under a central service key, never logged. A replay does not extend a secret's lifetime. Expired ephemeral results require a new key and operation.

Successful creation returns `201`; accepted asynchronous work returns `202` with a command/job reference and `Location` of its status resource. `202` never asserts capture or analysis success. Null data, empty collections, unsupported capabilities, and failed analysis are distinct responses.

### 8.2 Browser-to-Central Operations

| Method and route | Request / response summary | Authorization and status |
|---|---|---|
| `POST /auth/login` | Login/password → session cookie, user/role, CSRF token | Unauthenticated; `200`; generic `401` for invalid/locked login, `429` rate limit |
| `POST /auth/logout` | Invalidate current browser session | Session + CSRF; `204` |
| `GET /auth/me` | Current user, role, effective scope, session expiry | Session; `200` |
| `GET /agents` | Authorized agents, capability/unlock/stale state | Operator/Admin; paginated `200` |
| `POST /agents` | Display name and configured management origin → pending identity/enrollment secret | Admin; `201`; secret shown once subject to idempotency expiry |
| `POST /agents/{agent_id}/credentials/rotate` | Provision replacement credential through controlled setup | Admin; `201`; old/new lifecycle in 4.4 |
| `POST /agents/{agent_id}/revoke` | Disable agent credentials and pending commands/grants | Admin; `200`; durable revocation |
| `GET /agents/{agent_id}/interfaces` | Stable interface IDs, mode/link support, management overlap | Assigned Operator/Admin; `200` |
| `POST /agents/{agent_id}/sessions` | Interface ID, mode=`live`, permitted options → IDs | Assigned Operator/Admin; `202` start command |
| `POST /agents/{agent_id}/imports` | Filename label, declared size/type → import session/command | Assigned Operator/Admin; `202`; no raw bytes |
| `POST /sessions/{session_id}/stop` | Expected session version → stop command | Assigned Operator/Admin; `202`; terminal stop may return `200` recorded result |
| `GET /commands/{command_id}` | State, deadline, error/result, linked session | Initiator with current target access or Admin; `200` |
| `GET /sessions` | Authorized history with filters/pagination | Operator/Admin; `200` |
| `GET /sessions/{session_id}` | Capture state, analysis state/outcomes, counters, artifact availability | Assigned Operator/Admin; `200` |
| `GET /sessions/{session_id}/traffic` | Structured summaries filtered by protocol/address/time | Assigned Operator/Admin; `200`; no packet bodies |
| `GET /dashboard` | Authorized fleet/per-agent snapshots, event/receipt times | Operator/Admin; `200` |
| `GET /alerts` | Source/agent/session-labelled alert summaries | Operator/Admin; paginated `200` |
| `GET /devices` | Inventory and probable-match evidence | Operator/Admin; paginated `200` |
| `POST /sessions/{session_id}/transfer-grants` | Operation `import` or `export` → scoped grant/agent origin/expiry | Assigned Operator/Admin; `201`; pending input/state may give `409` |
| `POST /sessions/{session_id}/analysis-jobs` | Retry failed/partial job using retained inputs | Assigned Operator/Admin; `202`; no arbitrary scripts |
| `POST /users`, `PATCH /users/{user_id}` | Create/disable/change role | Admin; `201`/`200`; invalidate affected sessions/scopes |
| `PUT /users/{user_id}/agent-access` | Replace explicit assignment list | Admin; `200`; increment permission version |
| `GET /policy`, `PUT /policy` | Read/update validated capture, threshold, retention policy | Admin; `200`; changes versioned and audited |
| `GET /audit-events` | Paginated audit retrieval | Admin; `200` |

Local user provisioning/password resets use protected administrative workflows; APIs never return stored password hashes. Agent origin changes require Admin policy update and allowlist validation. The central service does not fetch arbitrary user-supplied URLs, preventing transfer setup from becoming a general network proxy.

### 8.3 Agent-to-Central Operations

> **As built:** implemented agent endpoints are `POST /api/v1/agent/heartbeat` and `POST /api/v1/agent/reports`, both with `Authorization: Bearer <api-key>`. There is no `/agent/enroll` (DEV-13).

| Method and route | Contract | Outcome |
|---|---|---|
| `POST /agent/enroll` | One-use enrollment secret, proposed capabilities/version, idempotency key; no operational key needed yet | `201` identity and operational key; identical enrollment retry within delivery window returns original key; different reuse denied |
| `GET /agent/commands?limit=20` | Own pending commands only; short polling every two seconds | `200` list; central rechecks initiating user permission and command expiry before delivery |
| `POST /agent/commands/{id}/ack` | State `ACCEPTED`, `SUCCEEDED`, or `FAILED`; state version, result/error, event-time | `200`; target agent fixed by credential; monotonic state update |
| `POST /agent/reports` | Immutable batch ID, digest and bounded typed events | `200` durable acknowledgement; inconsistent reused batch ID gives `409` |
| `POST /agent/heartbeat` | Capability/version/unlock/interface state and clock quality | `200`; last-contact update; no raw frames |
| `POST /agent/transfer-grants/claim` | Grant token and transfer request identity | `200` scoped user/session/operation; atomically consume and reauthorize; wrong agent denied |

Pending command reauthorization prevents disabled users or removed assignments from executing queued operations. Accepted work can have begun before a later revocation; revocation blocks subsequent authorization rather than retroactively erasing already captured data. Agent heartbeat is proposed every five seconds even without active capture.

### 8.4 Examples and Message Schemas

**Live start request:** `POST /api/v1/agents/{agent_id}/sessions` with cookie, `X-CSRF-Token`, and `Idempotency-Key` headers.

```json
{
  "mode": "live",
  "interface_id": "b3fbab1e-77b9-4fc6-bcfe-726ef462b9cc",
  "options": {"capture_mode": "promiscuous", "snaplen": 65535}
}
```

```json
{
  "command_id": "c6fc028d-7a1a-4b1f-9669-c83317a015d2",
  "session_id": "63e2fc78-6b8a-46de-b2aa-d882cc915155",
  "command_state": "PENDING",
  "status_url": "/api/v1/commands/c6fc028d-7a1a-4b1f-9669-c83317a015d2"
}
```

Options are checked against adapter capabilities and Admin policy. Truncated captures report truncation; throughput statistics do not pretend discarded payload bytes were saved.

**Agent report envelope:** actual agent identity is derived from authentication and must match the envelope.

```json
{
  "schema_version": 1,
  "agent_id": "075c9321-0d2a-4759-95b9-039729110d38",
  "batch_id": "d383b5d3-0c7c-46b6-bf24-5f9b87629fe1",
  "events": [{
    "event_id": "f43e7c9e-e78f-48ef-b39f-2629e9226c7e",
    "kind": "session_snapshot",
    "session_id": "63e2fc78-6b8a-46de-b2aa-d882cc915155",
    "version": 12,
    "event_time": "2026-09-27T10:30:02Z",
    "capture_state": "CAPTURING",
    "analysis_state": "NOT_STARTED",
    "counters": {"captured_packets": 4200, "captured_bytes": 2580000, "reported_drops": 0}
  }]
}
```

Initial limits are proposed as 1 MiB encoded JSON and 500 events per report batch. Large backlogs split into immutable batches. Envelopes are fully validated before atomic ingestion; invalid events reject the batch with field errors and no partial acknowledgement. Agent isolates a permanently invalid event into a visible quarantine record and rebuilds a new batch rather than retrying it forever or silently losing alerts.

The payload digest is computed over canonical validated JSON by both sides and persisted internally; it is not a required field omitted from the example. Canonicalization and schema-version rules are shared by `pps-contracts`. Within the delivery cache window, an enrollment retry must match the original pending identity, enrollment-secret digest, idempotency key, and request digest; a consumed enrollment secret never authorizes a second enrollment or a different key.

Alert schema includes `alert_id`, `session_id`, `event_time`, `source=zeek|anomaly`, `rule_id`, `severity`, bounded summary/evidence, and `analysis_generation`. Session snapshots include `artifact_availability` and per-analyzer outcome when final analysis runs. Re-analysis creates a separate generation; views show the active generation and preserve provenance rather than counting duplicated notices as new live events.

### 8.5 Agent-Local Transfer Contract

Transfer grants have a proposed 60-second lifetime. The central store retains only their digests except encrypted idempotency response material. Exchange rechecks current user/account/agent access and consumes the grant centrally before any bytes move; a central outage therefore denies new transfers. Agent prerequisite failure after claim consumes the grant; obtaining a replacement is an explicit authorized request.

| Method and agent route | Authentication / behavior |
|---|---|
| `POST /api/v1/transfers/exchange` | JSON central grant and requested operation; allowlisted browser Origin; agent claims centrally, validates prerequisites, returns transfer ID/token with ≤60-second start expiry |
| `PUT /api/v1/transfers/{id}/capture` | Import token in `X-Transfer-Token`; bounded `application/octet-stream`; declared size checked against streamed size; `202` on valid encrypted seal and job queue |
| `POST /api/v1/transfers/{id}/download` | Export token in header; `application/zip` stream with `Content-Disposition: attachment`; archive includes `capture.pcapng`, applicable logs, and manifest |
| `GET /api/v1/transfers/{id}` | Transfer token until lifecycle expiry; state/progress/error only; never returns the token again |

A transfer token opens at most one upload/download stream through an atomic `READY → STREAMING` transition; repeated stream-open requests return `409 TRANSFER_ALREADY_USED`. Export artifacts are pinned before opening. A proposed 15-minute inactivity timeout bounds stalled streams; there is no fixed 60-second limit on a started eight-hour-session export. Stream abort consumes the token; retry needs a new grant. No resumable raw transfer is claimed in v1.

Import limits use available budget and configured Admin maximum, not a hardcoded whole-file RAM buffer. Validate magic/format while encrypting staging; convert and fully validate before marking the session complete. Cross-origin transfer CORS permits only the configured UI origin, methods and headers above; transfer requests omit browser cookies. TLS origin trust and central/agent identity binding must be verified.

Archive manifest lists session/provenance, filenames, plaintext checksums, link/timestamp information, capture completeness, log applicability and analyzer outcomes. Export of partial/failed analysis requires explicit `allow_partial=true` in the grant request and includes failure status; missing logs are never silently presented as complete FR-15 output. Live artifacts require capture stop before export. Expired artifacts return `410`.

### 8.6 Filtering and Pagination

Collections accept `agent_id`, `session_id`, `protocol`, `address`, `from`, `to`, and source/status filters where applicable. UTC ranges are half-open `[from,to)`; malformed ranges return `422`. Addresses are canonicalized by type. A traffic address filter matches either observed source or destination; BLE summaries remain separate from IP summaries.

Default page size is 50, maximum 200. A server-issued opaque cursor binds filters, authorization scope/version, snapshot watermark, and ordering `(event_time, object_id)`; its signature prevents caller tampering. Expired or mismatched cursors return `400 INVALID_CURSOR`. Results provide `items`, `next_cursor`, and freshness. Queries apply access predicates before aggregation/pagination, so fleet counts cannot expose unauthorized agents. This offers a consistent per-query read snapshot; it does not claim a global simultaneous snapshot across independent agents.

## 9. Error Handling and Recovery

### 9.1 Error Representation

HTTP errors use RFC 9457 Problem Details JSON (`application/problem+json`) [R6]. The standard fields identify the problem and request occurrence; PPS extension fields provide a stable machine-readable code, correlation ID, retry guidance and bounded validation details. Responses exclude stack traces, local paths, secrets, and raw packet data.

```json
{
  "type": "urn:pps:problem:agent-locked",
  "title": "Agent artifacts are locked",
  "status": 409,
  "detail": "Unlock the agent locally before starting this operation.",
  "instance": "/api/v1/sessions/63e2fc78-6b8a-46de-b2aa-d882cc915155",
  "code": "AGENT_LOCKED",
  "correlation_id": "9b875cd6-f1a1-4923-8392-656c1b13a22a",
  "retryable": false
}
```

Asynchronous failures use the same `code`, safe detail, and correlation ID in command/job status; they do not change the original accepted `202` into a retroactive HTTP error. Unknown/inaccessible resource IDs both return `404` to avoid disclosing another user's resources. A known operation forbidden by role returns `403`.

### 9.2 Error Taxonomy and Handling

| Code / HTTP status where applicable | Trigger | Required response and recovery |
|---|---|---|
| `AUTH_REQUIRED` / 401 | Missing/expired browser or agent identity | Deny operation; browser returns to login; no writes |
| `ACCESS_DENIED` / 403 | Known role/action forbidden | Deny and audit; no blind retry |
| `RESOURCE_NOT_FOUND` / 404 | Missing or unauthorized target | Same safe response for both cases |
| `VALIDATION_ERROR` / 422 | Bad schema/options/time range | Bounded field errors; reject before execution |
| `UNSUPPORTED_INTERFACE` / 422 | Adapter/mode/link type unavailable | Report supported capabilities; suggest import path where applicable |
| `AGENT_LOCKED` / 409 | Protected operation without unlocked key | Defer processing; preserve artifacts; require local unlock |
| `INTERFACE_BUSY` / 409 | Active owner on selected interface | Keep existing capture; reject competing start |
| `MANAGEMENT_INTERFACE_CONFLICT` / 409 | Binding/capture overlap | Reject capture; correct topology; no override |
| `IDEMPOTENCY_CONFLICT` / 409 | Same key/batch ID with different content | Reject; require corrected identity/key; never overwrite accepted data |
| `COMMAND_EXPIRED` / status result | Command not accepted before deadline | No execution; UI permits fresh authorized request |
| `AGENT_UNAVAILABLE` / 503 | Transfer agent unavailable or known stale target | Show stale last-known state; command delivery bounded by expiry |
| `UPLOAD_TOO_LARGE` / 413 | Declared/streamed budget or policy limit | Stop upload; record failed import; securely remove unneeded encrypted staging |
| `INVALID_CAPTURE` / 422 | Invalid/truncated import structure | No successful session or analysis; preserve bounded diagnostic metadata |
| `ANALYZER_UNSUPPORTED` / job result | No supported detector path | Record applicability/PARTIAL or FAILED; no fabricated logs |
| `ANALYSIS_FAILED` / job result | Zeek exit, timeout, parse failure | Preserve capture; record per-analyzer error; controlled retry allowed |
| `ARTIFACT_CORRUPT` / 409 | Failed header/chunk authentication | Stop plaintext output; quarantine artifact; preserve evidence and audit |
| `ARTIFACT_EXPIRED` / 410 | Raw retention removed artifact | Keep retained session metadata; do not suggest retry will recover it |
| `GRANT_EXPIRED` / 410 | Unused transfer grant timed out | Obtain new authorization/grant; do not extend old token |
| `TRANSFER_ALREADY_USED` / 409 | Another stream already opened | Deny duplicate; explicit new grant needed |
| `STORAGE_EXHAUSTED` / 507 | Data budget/disk cannot safely accept writes | Reject new work; protective stop/flush; preserve durable prefix |
| `RATE_LIMITED` / 429 | Authentication/request budget exceeded | `Retry-After`; bounded client retry |
| `DEPENDENCY_UNAVAILABLE` / 503 | Missing Zeek/database/service resource | Fail affected operation visibly; unaffected capture may continue |
| `INTERNAL_ERROR` / 500 | Unexpected service failure | Safe response + correlation ID; diagnostic exception only in protected server logs |

If headers for an archive stream have already been sent, a mid-stream integrity/I/O failure cannot become a new JSON response. Abort the stream, mark the transfer failed, report a safe status error, and do not emit a successful archive footer. Server byte completion cannot prove the browser saved or opened the archive.

### 9.3 Delivery and Retry Rules

Reports and acknowledgements use exponential retry delay starting at one second, capped at 60 seconds, with jitter. A timeout or transient `5xx` retries the same immutable ID/body. `429` respects bounded `Retry-After`. Authentication failure stops delivery and surfaces credential remediation; validation failures quarantine visibly rather than infinite retries. No raw packet data goes into retry diagnostics.

The central ingestion transaction inserts the receipt and updates summaries/alerts together. A duplicate with the same digest returns the prior acknowledgement; different content under the same ID is a conflict. Agent outbox deletion occurs only after acknowledgement. This is at-least-once delivery with deduplicated effects, not a claim of exactly-once network delivery.

The agent persists a command before side effects. Crash recovery reconciles the session/artifact/helper owner before re-executing a start; an existing reserved session is resumed or marked interrupted rather than duplicated. A lost success response is repaired by re-sending the persisted acknowledgement. No assumption of a distributed transaction between capture hardware and SQLite is made.

### 9.4 Startup and Crash Reconciliation

1. Acquire the single-agent-instance lock and validate configuration, package/schema versions, management binding, and dependencies. Do not accept commands during migrations/recovery.
2. Open stores and inspect nonterminal sessions/jobs. Recover available durable encrypted boundaries only after required local unlock; preserve locked artifacts and show deferred recovery meanwhile.
3. The helper's ownership/watchdog contract stops capture when its coordinator disappears; it does not keep an untracked privileged process writing indefinitely. Reconcile any remaining helper by session/instance identity before new interface reservation.
4. Mark interrupted live sessions with last durable data/counters and actual reason. Imports interrupted before validation are failed imports. Never assert every received frame was flushed.
5. Expired worker leases become queued retry candidates only after prior worker termination is confirmed. Retry writes a new analysis generation; prior outputs remain labelled until superseded.
6. Retry persisted outcomes/outbox batches and reconcile central command state. Central restart restores persisted lockouts, permissions, commands, batch receipts, and audit before serving traffic.

### 9.5 Overload and Graceful Shutdown

Capture ingress, observation normalization, analysis jobs, outbox, transfer streams, and metadata writes have explicit bounded queues. Actual limits are configurable and measured against NFR-01/06. Drop counters include adapter/kernel and application queue loss where observable, with unknown loss labelled unknown. Dropped frames/observation gaps never silently become a healthy anomaly baseline.

At outbox capacity, persist mandatory alerts/session outcomes where reserved space permits and coalesce only unsent cumulative counters into a new snapshot. Never alter an already transmitted immutable batch. If durability cannot be maintained, stop new capture and report overload; do not discard alerts to preserve an appearance of freshness.

On controlled shutdown, stop new jobs/transfers, signal each helper, drain final frames within a bounded deadline, sync/seal artifacts, persist outcomes and queue state, close workers/streams, and terminate key-bearing processes. If the deadline is exceeded, preserve the last durable prefix and mark interruption. Loss of central connectivity alone does not stop a healthy local capture; local safety/storage exhaustion can.

## 10. Design Verification and Test-Plan Handoff

### 10.1 Verification Scope and Current Evidence

Document verification checks whether the design is internally coherent and traceable. Product validation checks whether an implementation meets the SRS. Only document verification has been performed for this draft; the repository contains no PPS implementation on which to run functional, security, performance, or recovery tests.

| Check | Draft evidence | Evidence boundary |
|---|---|---|
| Baseline traceability | Section 5 contains each of the 38 numbered SRS entries once: 20 FR, eight NFR, four SEC objectives, six SEC requirements | Complete mapping does not establish compliance |
| Additional constraints | Section 5.5 records eight local labels for material unnumbered baseline constraints | Labels do not amend the SRS |
| Diagram syntax | All eight Mermaid blocks parse: three architecture/security flowcharts, one entity view, one state view, three sequence diagrams | Syntax only; visual rendering/layout and GitHub presentation not approved |
| Structured examples | All four fenced JSON examples parse | JSON syntax only; no running server or executable schema validation |
| View-to-contract review | Components, deployment, ownership, interaction flows and API contracts reviewed together under 10.2 | Human design review, not formal proof or integration execution |
| Submission coverage | Section 10.5 maps the requested architecture/design deliverables to populated sections | Complete review draft; final approval remains with the team |
| Runtime/dependency claims | Open issues and prototype gates explicitly retained | No capture, browser compatibility, cryptographic format, or Zeek pipeline validation claimed |

No test-plan execution result, statement-coverage result, benchmark, or security approval is implied by these checks. References identify design inputs; they do not establish that the proposed implementation exists.

### 10.2 Cross-View Consistency Rules

| Invariant | Where the draft enforces it | Review disposition |
|---|---|---|
| Every raw artifact has one owning agent; central reporting contains summaries | 3.2–3.5, 4.7–4.8, 6.2, 7.2–7.3, 8.5 | Direct transfer preserves locality; supported browser/network topology still needs prototype evidence |
| User and agent identities cannot substitute for each other | 4.3–4.4, 7.1–7.3, 8.1–8.3 | Distinct cookie, agent-key, grant and transfer-token contracts |
| Capture success and analyzer success are different outcomes | 3.5, 6.3–6.4, 7.1–7.2, 8.4, 9.2 | Required log applicability remains an SRS clarification gate |
| A request accepted centrally is not an operation confirmed by the agent | 4.4, 6.3, 7.1, 8.1–8.3, 9.3 | Durable command state and acknowledgements preserve this distinction |
| Retries do not create duplicate captures or inflate counters | 6.3, 6.6, 8.1, 8.4, 9.3–9.4 | Stable IDs, immutable batches, state versions and restart reconciliation specified; fault tests needed |
| Privileges and management binding stay separate from captured interfaces | 3.4, 4.5, 4.8, 6.1, 9.2 | Helper boundary and explicit overlap checks; topology remains open OI-06 |
| Protected artifacts cannot be processed without local key unlock | 4.6–4.7, 6.3, 7.1–7.3, 9.2/9.4 | Locked and recovery-waiting states are explicit; onboarding impact requires usability evidence |
| Anomaly/correlation calculations use event-time and show uncertainty | 3.7, 6.4, 7.2, 8.6 | Clock accuracy and detection tuning remain open; timestamps do not imply synchronized clocks |
| Loss, stale state and missing artifacts remain visible | 6.3, 6.5–6.6, 8.4–8.6, 9.2–9.5 | No silent conversion of interrupted/partial states to complete |
| Major packages have defined deployable contracts | 3.3, 6.1, 8 | Package boundaries proposed; installation and package-specific coverage remain unverified |

A violation discovered during implementation requires updating the affected views together. Changing an endpoint, state, artifact rule, or privilege boundary must also update its sequence diagram, traceability row, error behavior, and relevant test-plan reference.

### 10.3 Handoff to the Companion Test Plan

The teammate's Test Plan owns test-case IDs, procedures, schedules, responsibilities, environments and execution records. The table below supplies design-specific test inputs and observable outcomes to help that plan cover the SRS without duplicating it.

| Verification area | Design inputs / fixtures | Observable evidence to retain | SRS links |
|---|---|---|---|
| Capture and import | Supported/unsupported adapters; labelled Ethernet, Wi-Fi and BLE samples; valid/invalid PCAP and PCAPNG | Capability report, session transitions, decrypted output parsed independently, timestamps/counters | FR-01–FR-06 |
| Zeek and scripts | Benign/conflicting ARP mappings; approved/unexpected SSID-BSSID pairs; traffic with/without DNS/HTTP; unsupported formats | Per-analyzer outcome, actual logs/notices, labelled detections, false-positive examples | FR-07, FR-08, FR-10 |
| Statistical anomalies | Constant/changing baseline, warm-up, zeros, gaps, threshold boundary, replayed/offline observations | Prior samples, computed mean/deviation, metric/config versions and source-labelled alert set | FR-09, FR-10 |
| Sessions and queries | Concurrent interfaces, conflicting starts, lost acknowledgements, >50 sessions, combined filter and pagination datasets | Command/session separation, independently controlled capture, retained metadata, authorized filtered result sets | FR-11–FR-15 |
| Inventory/correlation | Public/private/randomized addresses; known/unknown OUI; vendor matches with overlapping/nonoverlapping times | Unmerged observations, vendor provenance, probable labels/evidence, clock uncertainty | FR-16, FR-17 |
| Multi-agent identity and access | Admin/Operator identities; assigned/unassigned agents; enrollment reuse, rotation, revocation; forged body agent IDs | Rejected requests leave no unauthorized writes; scoped fleet views; actor-linked audit | FR-18–FR-20, SEC-OBJ-02/04, SEC-REQ-03/05/06 |
| Cryptography and transport | Wrong passphrase, altered header/chunk/order, locked restart; HTTP, weak TLS, wrong/untrusted certificates | Independent artifact integrity/recovery checks, disk/temp leakage inspection, denied transport/processing | SEC-OBJ-01, SEC-REQ-01/02; SRS 5.2 |
| Isolation and hostile input | Management-interface overlap; shell-like names; malformed capture; captured HTML; oversized upload | Binding rejection, fixed helper arguments, escaped UI output, bounded parser/worker behavior | SEC-OBJ-03, SEC-REQ-04; SRS 2.5 |
| Faults and resource limits | Kill coordinator/worker mid-write, disk full, central outage, duplicate batches, audit-store failure | Last durable readable prefix, explicit interruption, no duplicate totals/jobs, visible pending/quarantined events | NFR-05, SEC-REQ-05; SRS 5.2 |
| Throughput and endurance | Defined laptop hardware, traffic source and capture topology; 50 Mbps/ten minutes; ≤5 Mbps/eight hours | Sent/captured/dropped counts, throughput, storage including overhead, four-hour unattended process record | NFR-01/02/05 |
| Footprint and fleet scaling | Ten authenticated agents; defined typical traffic; capture/helper/Zeek process tree | UI refresh and data-age measurements, idle RAM, sustained normalized CPU, queue/backlog sizes | NFR-06/07, FR-11 |
| Packaging and usability | Clean package environments, first-time users, 360 px and larger views in three browsers | Per-package installation/contracts and ≥70% owned-source coverage; timed first session/import; screenshots and task outcomes | NFR-03/04/08 |

Tests use controlled authorized networks and versioned sample fixtures. Record source dataset/provenance, expected results, fixture checksums, pinned tool versions, OS/hardware, policy/config version and chosen measurement method. A test that cannot run because a capability is absent is recorded as not executed/unsupported with the related mandatory requirement still unresolved, not automatically passed.

FR-11 measures regular UI refresh; measurement of source-data age is recorded separately. NFR-07's ten-second loaded refresh bound does not silently replace the five-second normal refresh requirement. NFR-01 frame-loss accounting must include observable kernel/application loss and disclose unknown sources. An advertised nanosecond timestamp field is not a test of 1 ms accuracy.

### 10.4 Implementation Gates and Supporting Deliverables

Before implementation claims compliance, close these gates with reviewed decisions and evidence:

| Gate | Required decision/evidence | Owner to assign | Related open issue |
|---|---|---|---|
| G-01 Protocol capability | Demonstrate actual capture link formats, ARP events and custom AP-script evidence path; agree how required logs apply to BLE/non-IP input | Capture/analysis team | OI-02 |
| G-02 Time contract | Define 1 ms accuracy reference, imported timestamp treatment, synchronization and cross-agent uncertainty bounds | Capture/design team | OI-03 |
| G-03 Protected artifact processing | Freeze reviewed binary encoding/test vectors; demonstrate complete-chunk kill recovery and Zeek I/O without persistent plaintext; confirm SRS 5.2 interpretation | Security/analysis team | OI-04 |
| G-04 Transfer deployment | Demonstrate trusted reachable management endpoints and bounded large downloads in Chrome/Firefox/Edge; agree topology without a raw central relay | UI/deployment team | OI-05 |
| G-05 Management separation | Document supported interface/address layout and prove overlap checks on each live-capture platform | Deployment/capture team | OI-06 |
| G-06 Tunable behavior | Accept API-key lifecycle, local unlock/onboarding, live-vs-final alert timing and statistical defaults using fixtures/usability evidence | Whole team | OI-01/07/08 |
| G-07 Support matrix | Choose demo platforms/modes and pin package/tool versions; report best-effort capabilities explicitly | Whole team | OI-09 |

No person has been assigned these tasks by this document. The team assigns owners and dates during review. For a mandatory requirement that remains infeasible, record a formal SRS change or a declared unmet requirement; reducing scope in implementation without updating the baseline is not a resolution.

Implementation packaging also produces: (a) an operator quick-start including local unlock and offline import; (b) a one-page Admin guide for management topology, enrollment/rotation/revocation and policy; (c) a supported capability/version matrix; (d) a dependency and license inventory covering distributions, bundled scripts and OUI data; (e) a versioned OpenAPI/schema contract; and (f) repeatable installation, fixture and diagnostic instructions. These are future supporting deliverables, not claimed files in the current checkout.

### 10.5 Requested Deliverable Coverage and Review Record

| Requested item | Document location |
|---|---|
| IEEE-format design description | Document identification; Sections 1–2; viewpoints, rationale, references and review controls throughout |
| Component diagram and descriptions | Sections 3.2–3.3 |
| Architectural pattern | Section 3.1 |
| Traceability to requirements | Section 5 |
| Security architecture | Section 4 |
| Other architecture sections | Context/scope, deployment, flows, runtime constraints and risks in Sections 1–3 |
| At least two UML sequence diagrams | Three Mermaid sequences, Sections 7.1–7.3 |
| API design | Section 8 |
| Error handling | Section 9 |
| Other design sections | Package/internal interfaces, entities, state model, algorithms, artifact/retention design and UI behavior in Section 6 |
| Verification and design rationale | Sections 10–11 |

**Review record:** version 1.0 is the completed specification for team review. Reviewers, dates, accepted decisions, SRS changes, and final approval are not filled in or inferred from permission to continue writing. The team should verify the document, accept or amend the proposals, and record disposition of OI-01–OI-09 before assigning an approved version. Until then, this document can guide discussion and prototypes but does not freeze implementation or certify IEEE/product compliance.

## 11. Design Decisions and Open Issues

### 11.1 Proposed Decisions

| ID | Proposal | Reason | Status |
|---|---|---|---|
| AD-01 | Distributed client–server system; layered central application; pipeline agent | Supports the SRS multi-agent model and separates capture from presentation | Awaiting review |
| AD-02 | One agent implementation for standalone and distributed deployments | Avoids inconsistent capture and analysis behavior between modes | Awaiting review |
| AD-03 | Durable agent-initiated HTTPS command polling and summary reporting | Avoids requiring inbound access to every monitoring host; supports retries | Awaiting review |
| AD-04 | Separate local and central SQLite databases; encrypted agent-local artifacts | Matches metadata storage and raw-data locality constraints | Awaiting review |
| AD-05 | Restricted capture helper; unprivileged coordination, analysis, and web services | Limits the processes that need host capture privileges | Awaiting review |
| AD-06 | Live normalized metrics; completed-session Zeek jobs | Preserves FR-07 while supporting live UI and statistical anomalies | Awaiting review |
| AD-07 | Per-agent API keys with one-use enrollment, TLS, rotation and immediate revocation | Uses the simpler of the two SRS-approved agent authentication mechanisms | Part 2 proposal; awaiting review |
| AD-08 | Local Operator unlock; passphrase-derived wrapping key and authenticated encrypted session artifacts | Keeps artifact secrets on the owning host and distinguishes locked/unlocked operation | Part 2 proposal; prototype and wording review required |
| AD-09 | Direct HTTPS import/export between browser and agent on a management endpoint | Preserves raw-data locality without a central raw archive relay | Part 2 proposal; reachability/topology review required |
| AD-10 | Server-side browser sessions and explicit per-agent access assignments | Supports revocation, server-side authorization, and separation of user/agent identities | Part 2 proposal; awaiting review |
| AD-11 | Session-local event-time rolling baselines with explicit warm-up and zero-deviation handling | Makes FR-09 reproducible for both live and offline processing | Part 3 proposal; threshold/usability tuning pending |
| AD-12 | Durable commands/outbox and cumulative versioned snapshots | Allows replay after outages without duplicate captures or inflated totals | Part 3 proposal; fault verification pending |
| AD-13 | One-use central grant exchanged for an agent-local transfer token | Rechecks current access without exposing raw archives or passphrases centrally | Part 3 proposal; browser streaming prototype pending |

### 11.2 Open Issues

| ID | Question to resolve | Related requirements | Required disposition |
|---|---|---|---|
| OI-01 | API keys or client certificates; enrollment and revocation lifecycle | FR-18, SEC-REQ-06; SRS Appendix C.3 | API-key lifecycle proposed in 4.4/AD-07; awaiting team review |
| OI-02 | Which packet formats/analyzers support BLE, ARP, and monitor-mode AP detection? | FR-02, FR-07, FR-08 | ARP events documented in R7; AP/BLE evidence path and log applicability remain prototype/SRS gates in 6.4 |
| OI-03 | What does 1 ms monotonic accuracy mean, and how are agents time-aligned? | FR-04, FR-17 | Fields and uncertainty defined in 6.4; measurement reference and cross-agent tolerances still need agreement |
| OI-04 | How can encrypted active captures recover into readable PCAPNG without persistent plaintext? | FR-05, SRS 5.2, SEC-REQ-01 | Candidate PPSENC/1 layout and recovery in 6.5/9.4; exact encoding/test vectors, protected Zeek I/O and SRS interpretation remain gates |
| OI-05 | Which export topology preserves locality and supports deployment reachability? | FR-15, SRS 2.5 | Direct transfer and grant contract in 7.3/8.5; reachable trusted endpoint and bounded browser streaming still require validation |
| OI-06 | Does the deployment have a management address distinct from captured interfaces? | SEC-REQ-04 | Define a supported topology and startup validation |
| OI-07 | How should live alerts differ from delayed Zeek notices in the UI? | FR-07, FR-09, FR-10, FR-11 | Timing/freshness and source labels proposed in 6.6/7.1; awaiting review |
| OI-08 | Which baseline metrics, warm-up period, and threshold are appropriate? | FR-09; SRS Appendix C.2 | Explicit proposed algorithm/defaults in 6.4/AD-11; tune using labelled benign/anomalous fixtures |
| OI-09 | Is Windows/macOS live capture included in the demonstration scope? | SRS 2.4, Appendix C.1 | Confirm supported-platform matrix |

## 12. References

1. PPS project team, [Software Requirements Specification](SRS.md) — see that document's own revision history for the version this design was baselined against.
2. IEEE, [IEEE 1016-2009 — Standard for Information Technology—Systems Design—Software Design Descriptions](https://standards.ieee.org/ieee/1016/4502/). Used for the design-description framework; accessed 27 September 2026.
3. OWASP, [Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html). Source of the Argon2id password-hashing baseline in Section 4.3; accessed 27 September 2026.
4. OWASP, [Cryptographic Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html). Authenticated encryption and envelope-key principles underlying Section 4.6; accessed 27 September 2026. The proposed chunk format and workflow are PPS design choices, not formats prescribed by OWASP.
5. Mermaid, [Sequence Diagram Syntax](https://mermaid.js.org/syntax/sequenceDiagram). Notation for Section 7; accessed 27 September 2026.
6. IETF, [RFC 9457 — Problem Details for HTTP APIs](https://www.rfc-editor.org/rfc/rfc9457.html), July 2023. Error representation in Section 9.1; accessed 27 September 2026. PPS codes, retries and status-resource behavior are project contracts.
7. Zeek, [Packet Analyzers, version 6.0.9](https://docs.zeek.org/en/v6.0.9/script-reference/packet-analyzers.html). Documented ARP events and IEEE 802.11 analyzer identifiers informing Section 6.4; accessed 27 September 2026. This reference does not establish support for the proposed AP/BLE evidence path.

References above are denoted R1–R7 in the text. PPS-specific algorithms, endpoints and format proposals are authored design choices. Dependency-specific runtime behavior remains a feasibility question until validated on the pinned deployment versions.
