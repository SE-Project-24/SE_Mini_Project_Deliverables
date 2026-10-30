"""Entry point for `pps-central`.

Binds only to the configured management address (SEC-REQ-04); defaults to localhost.
Serves HTTPS by default (SEC-REQ-02): plain HTTP needs an explicit PPS_ALLOW_HTTP=1.
"""

import os
import sys
from pathlib import Path

import uvicorn

from pps_central.tls import ensure_self_signed


def server_options(env=os.environ) -> dict:
    host = env.get("PPS_MGMT_HOST", "127.0.0.1")
    options = {"host": host, "port": int(env.get("PPS_MGMT_PORT", "8000"))}
    if env.get("PPS_ALLOW_HTTP") == "1":
        return options

    cert, key = env.get("PPS_TLS_CERT"), env.get("PPS_TLS_KEY")
    if not (cert and key):
        tls_dir = Path(env.get("PPS_RESULTS_ROOT", "results")) / "tls"
        cert, key = ensure_self_signed(tls_dir, [host])
    # Python's server TLS context refuses anything older than TLS 1.2.
    return {**options, "ssl_certfile": str(cert), "ssl_keyfile": str(key)}


def run() -> None:
    options = server_options()
    if "ssl_certfile" not in options:
        print("WARNING: PPS_ALLOW_HTTP=1, serving plain HTTP (development only)", file=sys.stderr)
    uvicorn.run("pps_central.app:app", **options)


if __name__ == "__main__":
    run()
