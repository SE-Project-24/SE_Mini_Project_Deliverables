"""FastAPI application for the central service. All API routes live under /api/v1 (SAD 8.1)."""

from collections.abc import Callable
from datetime import datetime
from pathlib import Path

from fastapi import APIRouter, FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse

from pps_agent.session_store import DEFAULT_RETENTION, SessionStore
from pps_analysis.traffic import TrafficRecord, filter_traffic, load_session_traffic
from pps_central import __version__
from pps_contracts import SCHEMA_VERSION

STATIC_DIR = Path(__file__).parent / "static"

api = APIRouter(prefix="/api/v1")


def _get_store(request: Request) -> SessionStore:
    store = getattr(request.app.state, "session_store", None)
    if store is None:
        db_path = Path("results/sessions.db")
        db_path.parent.mkdir(parents=True, exist_ok=True)
        store = SessionStore(db_path)
        request.app.state.session_store = store
    return store


@api.get("/health")
def health() -> dict:
    return {"status": "ok", "version": __version__, "schema_version": SCHEMA_VERSION}


@api.get("/sessions")
def list_sessions(
    request: Request,
    agent_id: str | None = None,
    limit: int = Query(default=DEFAULT_RETENTION, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> list[dict]:
    """List recent sessions, showing at least the last 50 sessions (SAD 8.2, FR-13)."""
    store = _get_store(request)
    sessions = store.list_sessions(agent_id=agent_id, limit=limit, offset=offset)
    return [s.to_dict() for s in sessions]


@api.get("/sessions/{session_id}")
def get_session(request: Request, session_id: str) -> dict:
    """Retrieve session metadata by session ID (SAD 8.2, FR-13)."""
    store = _get_store(request)
    session = store.get(session_id)
    if not session:
        raise HTTPException(status_code=404, detail=f"session '{session_id}' not found")
    return session.to_dict()


@api.get("/sessions/{session_id}/traffic")
def get_session_traffic(
    request: Request,
    session_id: str,
    protocol: str | None = None,
    address: str | None = None,
    start_time: datetime | None = None,
    end_time: datetime | None = None,
) -> list[dict]:
    """Return traffic observations for a session filtered by protocol, address, and time (SAD 8.2, FR-14)."""
    traffic_provider = getattr(request.app.state, "traffic_provider", None)
    if traffic_provider:
        records: list[TrafficRecord] = traffic_provider(session_id)
    else:
        results_root = getattr(request.app.state, "results_root", Path("results"))
        records = load_session_traffic(results_root, session_id)

    filtered = filter_traffic(
        records,
        protocol=protocol,
        address=address,
        start_time=start_time,
        end_time=end_time,
    )
    return [r.to_dict() for r in filtered]


@api.get("/traffic")
def get_fleet_traffic(
    request: Request,
    protocol: str | None = None,
    address: str | None = None,
    start_time: datetime | None = None,
    end_time: datetime | None = None,
    agent_id: str | None = None,
    session_id: str | None = None,
    limit: int = Query(default=100, ge=1, le=1000),
) -> list[dict]:
    """Return traffic observations filtered by protocol, address, time range, and agent (combining with AND)."""
    fleet_provider = getattr(request.app.state, "fleet_traffic_provider", None)
    if fleet_provider:
        records: list[TrafficRecord] = fleet_provider()
    else:
        results_root = getattr(request.app.state, "results_root", Path("results"))
        records = []
        if session_id:
            records = load_session_traffic(results_root, session_id, agent_id or "local")
        elif Path(results_root).is_dir():
            for sdir in Path(results_root).iterdir():
                if sdir.is_dir():
                    records.extend(load_session_traffic(results_root, sdir.name, agent_id or "local"))

    filtered = filter_traffic(
        records,
        protocol=protocol,
        address=address,
        start_time=start_time,
        end_time=end_time,
        agent_id=agent_id,
    )
    return [r.to_dict() for r in filtered[:limit]]


def create_app(
    session_store: SessionStore | None = None,
    traffic_provider: Callable[[str], list[TrafficRecord]] | None = None,
    fleet_traffic_provider: Callable[[], list[TrafficRecord]] | None = None,
    results_root: Path = Path("results"),
) -> FastAPI:
    app = FastAPI(title="Pocket Packet Sniffer - Central", version=__version__)
    app.state.session_store = session_store
    app.state.traffic_provider = traffic_provider
    app.state.fleet_traffic_provider = fleet_traffic_provider
    app.state.results_root = results_root
    app.include_router(api)

    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    return app


app = create_app()
