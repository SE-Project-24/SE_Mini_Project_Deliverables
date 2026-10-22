"""FastAPI application for the central service. All API routes live under /api/v1 (SAD 8.1)."""

from pathlib import Path

from fastapi import APIRouter, FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse

from pps_agent.session_store import DEFAULT_RETENTION, SessionStore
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


def create_app(session_store: SessionStore | None = None) -> FastAPI:
    app = FastAPI(title="Pocket Packet Sniffer - Central", version=__version__)
    app.state.session_store = session_store
    app.include_router(api)

    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    return app


app = create_app()
