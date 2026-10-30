"""TLS for the central service (issue #19, SEC-REQ-02, SEC-REQ-04; STC-02, STC-06)."""

import ipaddress
import json
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request

import pytest
import uvicorn
from cryptography import x509
from fastapi.testclient import TestClient

from pps_agent.reporter import ReportError, send_report
from pps_central.app import create_app
from pps_central.main import server_options
from pps_central.tls import ensure_self_signed


def test_self_signed_certificate_covers_local_and_management_names(tmp_path):
    cert, key = ensure_self_signed(tmp_path, ["10.0.0.5", "central.lab"])

    loaded = x509.load_pem_x509_certificate(cert.read_bytes())
    san = loaded.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert set(san.get_values_for_type(x509.DNSName)) == {"localhost", "central.lab"}
    assert set(san.get_values_for_type(x509.IPAddress)) == {
        ipaddress.ip_address("127.0.0.1"), ipaddress.ip_address("10.0.0.5")}
    assert key.read_bytes().startswith(b"-----BEGIN PRIVATE KEY-----")


def test_existing_certificate_is_reused(tmp_path):
    cert, _ = ensure_self_signed(tmp_path, [])
    first = cert.read_bytes()
    ensure_self_signed(tmp_path, [])
    assert cert.read_bytes() == first


def test_https_is_the_default(tmp_path):
    options = server_options({"PPS_RESULTS_ROOT": str(tmp_path)})
    assert options["host"] == "127.0.0.1" and options["port"] == 8000
    assert options["ssl_certfile"] == str(tmp_path / "tls" / "cert.pem")


def test_plain_http_only_when_explicitly_allowed(tmp_path):
    options = server_options({"PPS_ALLOW_HTTP": "1", "PPS_RESULTS_ROOT": str(tmp_path)})
    assert "ssl_certfile" not in options
    assert not (tmp_path / "tls").exists()


def test_configured_certificate_and_management_address_are_used(tmp_path):
    options = server_options({
        "PPS_TLS_CERT": "c.pem", "PPS_TLS_KEY": "k.pem",
        "PPS_MGMT_HOST": "10.0.0.5", "PPS_MGMT_PORT": "9443",
    })
    assert options == {"host": "10.0.0.5", "port": 9443,
                       "ssl_certfile": "c.pem", "ssl_keyfile": "k.pem"}


def test_server_tls_context_requires_tls_1_2_or_newer():
    assert ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).minimum_version >= ssl.TLSVersion.TLSv1_2


def test_session_cookie_is_secure_over_https(tmp_path):
    app = create_app(results_root=tmp_path)
    app.state.auth_manager.create_user("admin", "AdminPass!123", "Admin")
    response = TestClient(app, base_url="https://testserver").post(
        "/api/v1/auth/login", json={"username": "admin", "password": "AdminPass!123"})
    assert "Secure" in response.headers["set-cookie"]


# --- real HTTPS server ----------------------------------------------------------------------

@pytest.fixture(scope="module")
def https_server(tmp_path_factory):
    root = tmp_path_factory.mktemp("central")
    app = create_app(results_root=root)
    cert, key = ensure_self_signed(root / "tls", [])
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(
        app, host="127.0.0.1", port=port, ssl_certfile=str(cert), ssl_keyfile=str(key),
        log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 15
    while not server.started and time.time() < deadline:
        time.sleep(0.05)
    assert server.started, "HTTPS test server did not start"
    yield app, f"https://127.0.0.1:{port}", str(cert)
    server.should_exit = True
    thread.join(timeout=10)


def test_stc02_trusted_https_connection_uses_tls_1_2_or_newer(https_server):
    _, url, cert = https_server
    context = ssl.create_default_context(cafile=cert)
    host, port = url.removeprefix("https://").split(":")
    with (socket.create_connection((host, int(port))) as raw,
          context.wrap_socket(raw, server_hostname=host) as tls):
        assert tls.version() in {"TLSv1.2", "TLSv1.3"}
    with urllib.request.urlopen(f"{url}/api/v1/health", context=context) as response:
        assert json.loads(response.read())["status"] == "ok"


def test_stc02_untrusted_certificate_is_rejected(https_server):
    _, url, _ = https_server
    with pytest.raises(urllib.error.URLError) as raised:
        urllib.request.urlopen(f"{url}/api/v1/health", context=ssl.create_default_context())
    assert isinstance(raised.value.reason, ssl.SSLCertVerificationError)


def test_agent_reports_over_https(https_server):
    app, url, cert = https_server
    _, key = app.state.agent_registry.register("laptop-tls", "admin")

    result = send_report(url, key, {"sessions": [], "alerts": []}, cafile=cert)
    assert result["agent"] == "laptop-tls"
    with pytest.raises(ReportError, match="--cafile"):
        send_report(url, key, {"sessions": [], "alerts": []})


@pytest.mark.parametrize(("allow_http", "warned"), [("1", True), ("0", False)])
def test_run_starts_uvicorn_and_warns_about_plain_http(monkeypatch, tmp_path, capsys,
                                                        allow_http, warned):
    from pps_central import main

    started = {}
    monkeypatch.setattr(main.uvicorn, "run", lambda app, **options: started.update(options))
    monkeypatch.setenv("PPS_ALLOW_HTTP", allow_http)
    monkeypatch.setenv("PPS_RESULTS_ROOT", str(tmp_path))
    main.run()
    assert ("ssl_certfile" in started) is not warned
    assert ("plain HTTP" in capsys.readouterr().err) is warned
