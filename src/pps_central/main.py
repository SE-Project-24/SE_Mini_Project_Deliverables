"""Entry point for `pps-central`.

Binds only to the configured management address (SEC-REQ-04); defaults to localhost.
TLS (SEC-REQ-02) is added in Sprint 2.
"""

import os

import uvicorn


def run() -> None:
    host = os.environ.get("PPS_MGMT_HOST", "127.0.0.1")
    port = int(os.environ.get("PPS_MGMT_PORT", "8000"))
    uvicorn.run("pps_central.app:app", host=host, port=port)


if __name__ == "__main__":
    run()
