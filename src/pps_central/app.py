"""FastAPI application for the central service. All API routes live under /api/v1 (SAD 8.1)."""

from pathlib import Path

from fastapi import APIRouter, FastAPI
from fastapi.responses import FileResponse

from pps_central import __version__
from pps_contracts import SCHEMA_VERSION

STATIC_DIR = Path(__file__).parent / "static"

api = APIRouter(prefix="/api/v1")


@api.get("/health")
def health() -> dict:
    return {"status": "ok", "version": __version__, "schema_version": SCHEMA_VERSION}


def create_app() -> FastAPI:
    app = FastAPI(title="Pocket Packet Sniffer - Central", version=__version__)
    app.include_router(api)

    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    return app


app = create_app()
