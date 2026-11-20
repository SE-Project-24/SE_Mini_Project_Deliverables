"""FastAPI application for the central service. All API routes live under /api/v1 (SAD 8.1)."""

import os
import sqlite3
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field

from pps_agent.session_store import DEFAULT_RETENTION, SessionStore
from pps_agent.at_rest import encryption_key
from pps_analysis.correlation import (
    ble_observations,
    correlate,
    session_observations,
)
from pps_analysis.devices import DeviceInventory
from pps_analysis.traffic import TrafficRecord, filter_traffic, load_session_traffic
from pps_capture import CapturePermissionError
from pps_capture.ble import BLECaptureError, scan_ble
from pps_central import __version__
from pps_central.agents import AgentRegistry
from pps_central.alerts import collect_alerts
from pps_central.auth import COOKIE_NAME, AuthManager
from pps_central.capture_manager import CaptureManager
from pps_central.export import ExportAuditLog, build_session_archive
from pps_central.reports import ReportStore
from pps_contracts import SCHEMA_VERSION

STATIC_DIR = Path(__file__).parent / "static"
# Where agents write sessions.db and per-session analysis results (single-agent Sprint 1 setup).
DEFAULT_RESULTS_ROOT = Path(os.environ.get("PPS_RESULTS_ROOT", "results"))

api = APIRouter(prefix="/api/v1")


def _get_store(request: Request) -> SessionStore:
    store = getattr(request.app.state, "session_store", None)
    if store is None:
        db_path = request.app.state.results_root / "sessions.db"
        db_path.parent.mkdir(parents=True, exist_ok=True)
        store = SessionStore(db_path)
        request.app.state.session_store = store
    return store


@api.get("/health")
def health() -> dict:
    return {"status": "ok", "version": __version__, "schema_version": SCHEMA_VERSION}




class UserCreateRequest(BaseModel):
    username: str
    password: str
    role: str = "Operator"


class LoginRequest(BaseModel):
    username: str
    password: str


def _get_auth(request: Request) -> AuthManager:
    manager = getattr(request.app.state, "auth_manager", None)
    if manager is None:
        manager = AuthManager(request.app.state.results_root / "auth.db")
        request.app.state.auth_manager = manager
    return manager


def _require_user(request: Request) -> dict:
    user = _get_auth(request).authenticate(request.cookies.get(COOKIE_NAME))
    if user is None:
        raise HTTPException(status_code=401, detail="Authentication required")
    return user


@api.post("/auth/login")
def login(body: LoginRequest, request: Request, response: Response) -> dict:
    try:
        result = _get_auth(request).login(body.username, body.password)
    except TimeoutError:
        raise HTTPException(status_code=423, detail="Account temporarily locked") from None
    except PermissionError:
        raise HTTPException(status_code=401, detail="Invalid username or password") from None

    response.set_cookie(
        key=COOKIE_NAME,
        value=result["token"],
        httponly=True,
        secure=request.url.scheme == "https"
        or os.environ.get("PPS_COOKIE_SECURE", "false").lower() == "true",
        samesite="strict",
        max_age=8 * 60 * 60,
        path="/",
    )
    return {"username": result["username"], "role": result["role"]}


@api.post("/auth/logout")
def logout(request: Request, response: Response) -> dict:
    _get_auth(request).logout(request.cookies.get(COOKIE_NAME))
    response.delete_cookie(COOKIE_NAME, path="/", httponly=True, samesite="strict")
    return {"status": "logged out"}


@api.get("/auth/me")
def current_user(request: Request) -> dict:
    return _require_user(request)


@api.post("/auth/users", status_code=201)
def create_user(body: UserCreateRequest, request: Request) -> dict:
    actor = _require_user(request)
    if actor["role"] != "Admin":
        raise HTTPException(status_code=403, detail="Admin role required")

    try:
        _get_auth(request).create_user(body.username, body.password, body.role)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        import sqlite3
        if isinstance(exc, sqlite3.IntegrityError):
            raise HTTPException(status_code=409, detail="Username already exists") from exc
        raise

    _get_export_audit(request).record_event(
        "configuration_change", actor["username"], resource="user",
        details={"action": "user_created", "username": body.username.strip(), "role": body.role},
    )
    return {"username": body.username.strip(), "role": body.role}


class AgentCreateRequest(BaseModel):
    name: str


def _require_admin(request: Request) -> dict:
    user = _require_user(request)
    if user["role"] != "Admin":
        raise HTTPException(status_code=403, detail="Admin role required")
    return user


def _require_agent(request: Request) -> dict:
    """Authenticate an agent by `Authorization: Bearer <api-key>` (SAD 8.1, SEC-REQ-06)."""
    scheme, _, key = request.headers.get("Authorization", "").partition(" ")
    agent = request.app.state.agent_registry.authenticate(key if scheme == "Bearer" else None)
    if agent is None:
        raise HTTPException(
            status_code=401,
            detail="Unknown, revoked or malformed agent credential",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return agent


@api.post("/agents", status_code=201)
def register_agent(body: AgentCreateRequest, request: Request, response: Response) -> dict:
    """Register an agent and return its API key. The key is shown only in this response (FR-18)."""
    admin = _require_admin(request)
    try:
        agent, api_key = request.app.state.agent_registry.register(body.name, admin["username"])
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except sqlite3.IntegrityError as exc:
        raise HTTPException(status_code=409, detail="Agent name already exists") from exc
    response.headers["Cache-Control"] = "no-store"
    _get_export_audit(request).record_event(
        "configuration_change", admin["username"], resource="agent",
        details={"action": "agent_registered", "agent_id": agent.get("id"), "name": body.name},
    )
    return {"agent": agent, "api_key": api_key}


# An agent counts as online if it reported or sent a heartbeat this recently.
ONLINE_SECONDS = 120


@api.get("/agents")
def list_agents(request: Request) -> list[dict]:
    """Registered agents with online state and how much data each has reported (FR-19)."""
    _require_user(request)
    counts = request.app.state.report_store.counts()
    agents = request.app.state.agent_registry.list_agents()
    now = time.time()
    for agent in agents:
        agent.update(counts.get(agent["name"], {"sessions": 0, "alerts": 0}))
        seen = agent["last_seen"]
        agent["online"] = not agent["revoked"] and seen is not None and now - seen < ONLINE_SECONDS
    return agents


@api.post("/agents/{agent_id}/revoke")
def revoke_agent(agent_id: str, request: Request) -> dict:
    admin = _require_admin(request)
    if not request.app.state.agent_registry.revoke(agent_id):
        raise HTTPException(status_code=404, detail="Agent not found")
    _get_export_audit(request).record_event(
        "configuration_change", admin["username"], resource="agent",
        details={"action": "agent_revoked", "agent_id": agent_id},
    )
    return {"agent_id": agent_id, "revoked": True}


class ReportedSession(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(min_length=1, max_length=64)
    interface: str = Field(max_length=128)
    start_time: datetime
    stop_time: datetime | None = None
    status: str = Field(default="completed", max_length=32)
    packet_count: int = Field(default=0, ge=0)
    byte_count: int = Field(default=0, ge=0)


class ReportedAlert(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source: str = Field(max_length=32)
    kind: str = Field(max_length=128)
    message: str = Field(default="", max_length=1000)
    time: datetime
    session_id: str = Field(min_length=1, max_length=64)
    src: str | None = Field(default=None, max_length=64)
    dst: str | None = Field(default=None, max_length=64)


class AgentReport(BaseModel):
    """Session metadata and alerts only; capture files never leave the agent (SAD 3.3 A-10)."""
    model_config = ConfigDict(extra="forbid")
    sessions: list[ReportedSession] = Field(default_factory=list, max_length=500)
    alerts: list[ReportedAlert] = Field(default_factory=list, max_length=5000)


def _utc_iso(value: datetime) -> str:
    return (value if value.tzinfo else value.replace(tzinfo=UTC)).astimezone(UTC).isoformat()


@api.post("/agent/reports")
def agent_report(
    body: AgentReport, request: Request, agent: Annotated[dict, Depends(_require_agent)]
) -> dict:
    """Store an agent's sessions and alerts under its registered name (FR-19, SEC-REQ-06)."""
    request.app.state.agent_registry.touch(agent["agent_id"])
    sessions = [
        {**s.model_dump(), "start_time": _utc_iso(s.start_time),
         "stop_time": _utc_iso(s.stop_time) if s.stop_time else None,
         "artifacts_expired": False, "reported": True}
        for s in body.sessions
    ]
    alerts = [{**a.model_dump(), "time": _utc_iso(a.time)} for a in body.alerts]
    result = request.app.state.report_store.ingest(agent["name"], sessions, alerts)
    return {"agent": agent["name"], **result}


@api.post("/agent/heartbeat")
def agent_heartbeat(request: Request) -> dict:
    """Agent check-in. Rejects unregistered or revoked agents before doing anything else."""
    agent = _require_agent(request)
    request.app.state.agent_registry.touch(agent["agent_id"])
    return {"agent_id": agent["agent_id"], "name": agent["name"], "status": "ok"}


class CaptureRequest(BaseModel):
    interface: str
    mode: str = "ethernet"


def _get_capture_manager(request: Request) -> CaptureManager:
    manager = getattr(request.app.state, "capture_manager", None)
    if manager is None:
        manager = CaptureManager(_get_store(request))
        request.app.state.capture_manager = manager
    return manager


class BLEScanRequest(BaseModel):
    duration: float = 5


@api.post("/ble/scans")
async def ble_scan(request: Request, body: BLEScanRequest) -> dict:
    _require_user(request)
    if getattr(request.app.state, "ble_scanning", False):
        raise HTTPException(status_code=409, detail="A BLE scan is already running")
    request.app.state.ble_scanning = True
    try:
        return await scan_ble(request.app.state.results_root, body.duration)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except BLECaptureError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    finally:
        request.app.state.ble_scanning = False


@api.get("/correlations")
def list_correlations(request: Request, agent_id: str | None = None) -> list[dict]:
    """Probable cross-interface device matches, labelled "probable" (FR-17, SAD A-08)."""
    _require_user(request)
    sessions = _get_store(request).list_sessions(agent_id=agent_id, limit=500)
    observations = session_observations(sessions)
    if agent_id in (None, "local"):
        observations += ble_observations(request.app.state.results_root, "local")
    return correlate(observations)


@api.get("/interfaces")
def list_interfaces(request: Request) -> list[dict]:
    _require_user(request)
    try:
        return _get_capture_manager(request).interfaces()
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@api.post("/captures")
def start_capture(request: Request, body: CaptureRequest) -> dict:
    user = _require_user(request)
    try:
        session = _get_capture_manager(request).start(body.interface, body.mode)
        _get_export_audit(request).record_event(
            "capture_started", user["username"], session_id=session["id"],
            resource=body.interface, details={"mode": body.mode},
        )
        return session
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except CapturePermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@api.post("/captures/{session_id}/stop")
def stop_capture(request: Request, session_id: str) -> dict:
    user = _require_user(request)
    try:
        session = _get_capture_manager(request).stop(session_id)
        _get_export_audit(request).record_event(
            "capture_stopped", user["username"], session_id=session_id,
            resource=session.get("interface"),
            details={"packet_count": session.get("packet_count", 0),
                     "byte_count": session.get("byte_count", 0)},
        )
        return session
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc

@api.get("/sessions")
def list_sessions(
    request: Request,
    agent_id: str | None = None,
    limit: int = Query(default=DEFAULT_RETENTION, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> list[dict]:
    _require_user(request)
    """List recent sessions, showing at least the last 50 sessions (SAD 8.2, FR-13)."""
    store = _get_store(request)
    local = [s.to_dict() for s in store.list_sessions(agent_id=agent_id, limit=limit + offset)]
    reported = request.app.state.report_store.list_sessions(agent_id, limit + offset)
    merged = sorted(local + reported, key=lambda s: s["start_time"], reverse=True)
    return merged[offset:offset + limit]


@api.get("/sessions/{session_id}")
def get_session(request: Request, session_id: str) -> dict:
    _require_user(request)
    """Retrieve session metadata by session ID (SAD 8.2, FR-13)."""
    store = _get_store(request)
    session = store.get(session_id)
    if not session:
        raise HTTPException(status_code=404, detail=f"session '{session_id}' not found")
    return session.to_dict()


@api.get("/alerts")
def list_alerts(
    request: Request,
    agent_id: str | None = None,
    session_id: str | None = None,
    source: str | None = None,
    limit: int = Query(default=200, ge=1, le=1000),
) -> list[dict]:
    _require_user(request)
    """Alerts from Zeek notices and anomaly flags, newest first, labelled by source and agent (FR-10)."""
    local = collect_alerts(request.app.state.results_root, agent_id, session_id, source, limit)
    reported = request.app.state.report_store.list_alerts(agent_id, session_id, source, limit)
    merged = sorted([a.to_dict() for a in local] + reported, key=lambda a: a["time"], reverse=True)
    return merged[:limit]


@api.get("/sessions/{session_id}/traffic")
def get_session_traffic(
    request: Request,
    session_id: str,
    protocol: str | None = None,
    address: str | None = None,
    start_time: datetime | None = None,
    end_time: datetime | None = None,
    agent_id: str | None = None,
) -> list[dict]:
    _require_user(request)
    provider: Callable[[str], list[TrafficRecord]] = request.app.state.traffic_provider
    records = provider(session_id)
    filtered = filter_traffic(records, protocol, address, start_time, end_time, agent_id)
    return [record.to_dict() for record in filtered]


@api.get("/traffic")
def get_traffic(
    request: Request,
    session_id: str | None = None,
    protocol: str | None = None,
    address: str | None = None,
    start_time: datetime | None = None,
    end_time: datetime | None = None,
    agent_id: str | None = None,
) -> list[dict]:
    _require_user(request)
    traffic_provider: Callable[[str], list[TrafficRecord]] = request.app.state.traffic_provider
    fleet_provider: Callable[[], list[TrafficRecord]] = request.app.state.fleet_traffic_provider

    records = traffic_provider(session_id) if session_id else fleet_provider()
    filtered = filter_traffic(records, protocol, address, start_time, end_time, agent_id)
    return [record.to_dict() for record in filtered]


@api.get("/devices")
def list_devices(
    request: Request,
    agent_id: str | None = None,
    session_id: str | None = None,
) -> list[dict]:
    """Device inventory with unique MAC/BLE/IP addresses and OUI manufacturer lookup (FR-16, SAD A-08).

    Scans traffic records and capture files from the results root for unique devices and resolves
    manufacturer names from the first 3 octets of each MAC/BLE address via the bundled OUI table.
    """
    _require_user(request)
    traffic_provider: Callable[[str], list[TrafficRecord]] = request.app.state.traffic_provider
    fleet_provider: Callable[[], list[TrafficRecord]] = request.app.state.fleet_traffic_provider

    records = traffic_provider(session_id) if session_id else fleet_provider()
    if agent_id:
        records = [r for r in records if r.agent_id == agent_id]

    inventory = DeviceInventory()
    inventory.ingest(records)

    root = Path(request.app.state.results_root)
    if session_id:
        dirs = [root / session_id] if (root / session_id).is_dir() else []
    else:
        dirs = [d for d in root.iterdir() if d.is_dir()] if root.is_dir() else []

    for sdir in dirs:
        for suffix in (".pcapng", ".pcap"):
            cap = next((candidate for candidate in (
                sdir / f"capture{suffix}", sdir / f"capture{suffix}.enc"
            ) if candidate.is_file()), None)
            if cap is not None:
                inventory.ingest_pcap(cap, session_id=sdir.name)
                break

    inventory.ingest_ble(root)

    return inventory.devices()


def _get_export_audit(request):
    audit = getattr(request.app.state, "export_audit", None)
    if audit is None:
        audit = ExportAuditLog(request.app.state.results_root / "export_audit.db")
        request.app.state.export_audit = audit
    return audit


@api.get("/sessions/{session_id}/export")
def export_session(request: Request, session_id: str) -> StreamingResponse:
    """Download session PCAPNG + Zeek logs as a zip archive (FR-15, TC-08).

    Requires an authenticated user session. The export is written to an audit log.
    """
    import time as _time
    user = _require_user(request)
    store = _get_store(request)
    session = store.get(session_id)
    session_meta: dict = {}
    if session:
        session_meta = session.to_dict()
    else:
        reported = request.app.state.report_store.list_sessions(limit=500)
        for s in reported:
            if s.get("id") == session_id:
                session_meta = s
                break

    exported_at = _time.time()
    try:
        archive = build_session_archive(
            request.app.state.results_root,
            session_id,
            session_meta,
            user["username"],
            exported_at,
        )
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    audit = _get_export_audit(request)
    audit.record(session_id, user["username"], archive_bytes=len(archive))
    audit.record_event(
        "session_exported", user["username"], session_id=session_id,
        resource="session_archive", details={"archive_bytes": len(archive)},
    )

    filename = f"session_{session_id}.zip"
    return StreamingResponse(
        iter([archive]),
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@api.get("/sessions/{session_id}/export/audit")
def list_export_audit(request: Request, session_id: str) -> list[dict]:
    """List export audit entries for a session (FR-15, SEC-REQ)."""
    _require_admin(request)
    return _get_export_audit(request).list_exports(session_id=session_id)


@api.get("/exports/audit")
def list_all_exports(
    request: Request,
    limit: int = Query(default=200, ge=1, le=1000),
) -> list[dict]:
    """List all export audit entries across all sessions, newest first (FR-15, SEC-REQ)."""
    _require_admin(request)
    return _get_export_audit(request).list_exports(limit=limit)


@api.get("/audit/events")
def list_security_audit_events(
    request: Request,
    limit: int = Query(default=200, ge=1, le=1000),
    session_id: str | None = None,
) -> list[dict]:
    """Admin-only audit trail for capture lifecycle, exports and configuration changes."""
    _require_admin(request)
    return _get_export_audit(request).list_events(session_id=session_id, limit=limit)


def create_app(
    session_store: SessionStore | None = None,
    results_root: Path | None = None,
    traffic_provider: Callable[[str], list[TrafficRecord]] | None = None,
    fleet_traffic_provider: Callable[[], list[TrafficRecord]] | None = None,
) -> FastAPI:
    if os.environ.get("PPS_REQUIRE_AT_REST_ENCRYPTION", "0") == "1":
        encryption_key()  # Fail during startup rather than silently store plaintext.
    app = FastAPI(title="Pocket Packet Sniffer - Central", version=__version__)
    app.state.session_store = session_store
    app.state.results_root = Path(results_root) if results_root else DEFAULT_RESULTS_ROOT
    app.state.results_root.mkdir(parents=True, exist_ok=True)

    def default_traffic_provider(session_id: str) -> list[TrafficRecord]:
        return load_session_traffic(app.state.results_root, session_id)

    def default_fleet_traffic_provider() -> list[TrafficRecord]:
        records: list[TrafficRecord] = []
        for session_dir in app.state.results_root.iterdir():
            if session_dir.is_dir():
                records.extend(load_session_traffic(app.state.results_root, session_dir.name))
        return records

    app.state.traffic_provider = traffic_provider or default_traffic_provider
    app.state.fleet_traffic_provider = fleet_traffic_provider or default_fleet_traffic_provider

    app.state.auth_manager = AuthManager(app.state.results_root / "auth.db")
    app.state.agent_registry = AgentRegistry(app.state.results_root / "agents.db")
    app.state.report_store = ReportStore(app.state.results_root / "reports.db")
    admin_name = os.environ.get("PPS_BOOTSTRAP_ADMIN_USERNAME")
    admin_password = os.environ.get("PPS_BOOTSTRAP_ADMIN_PASSWORD")
    if admin_name and admin_password:
        import sqlite3
        try:
            app.state.auth_manager.create_user(admin_name, admin_password, "Admin")
        except sqlite3.IntegrityError:
            pass
    app.include_router(api)

    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    return app


app = create_app()
