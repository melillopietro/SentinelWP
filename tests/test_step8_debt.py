"""Step 8 regressions: technical debt that hid bugs or widened the attack surface."""
import re
import socket
from pathlib import Path

import pytest

from app import app

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def client():
    app.config["TESTING"] = True
    app.config["WTF_CSRF_ENABLED"] = False
    return app.test_client()


def test_dead_modules_are_gone():
    import importlib.util

    import core.auth

    assert hasattr(core.auth, "__path__"), "core.auth must be the package, not the shadowed module"
    assert not (ROOT / "core" / "auth.py").exists()
    assert importlib.util.find_spec("scanners.bruteforce_scanner") is None


def test_full_profile_is_safe_active():
    from scanners.orchestrator import SCAN_PROFILES

    assert SCAN_PROFILES["full"] == SCAN_PROFILES["safe-active"]
    assert SCAN_PROFILES["full"] is not SCAN_PROFILES["safe-active"]


def _login(client):
    with client.session_transaction() as sess:
        sess["user_id"] = "u-logout"
        sess["username"] = "logout-user"
        sess["role"] = "analyst"
        sess["tenant_id"] = "default-tenant"


def test_get_logout_does_not_end_the_session(client):
    _login(client)
    client.get("/logout")
    with client.session_transaction() as sess:
        assert sess.get("user_id") == "u-logout"


def test_post_logout_ends_the_session(client):
    _login(client)
    resp = client.post("/logout")
    assert resp.status_code == 302
    with client.session_transaction() as sess:
        assert "user_id" not in sess


def test_metrics_reachable_from_loopback(client, monkeypatch):
    monkeypatch.delenv("WSA_METRICS_TOKEN", raising=False)
    assert client.get("/metrics").status_code == 200


def test_metrics_hidden_from_public_addresses(client, monkeypatch):
    monkeypatch.delenv("WSA_METRICS_TOKEN", raising=False)
    monkeypatch.delenv("WSA_METRICS_PUBLIC", raising=False)
    resp = client.get("/metrics", environ_base={"REMOTE_ADDR": "93.184.216.34"})
    assert resp.status_code == 404


def test_metrics_token_is_enforced(client, monkeypatch):
    monkeypatch.setenv("WSA_METRICS_TOKEN", "s3cret-token")
    assert client.get("/metrics").status_code == 404
    ok = client.get("/metrics", headers={"Authorization": "Bearer s3cret-token"})
    assert ok.status_code == 200


def test_suite_blocks_real_network():
    from conftest import NetworkAccessBlocked

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        with pytest.raises(NetworkAccessBlocked):
            sock.connect(("192.0.2.1", 443))
    finally:
        sock.close()


def test_no_silent_exception_swallowing_in_runtime_code():
    pattern = re.compile(r"except Exception:[ \t]*\n[ \t]+pass[ \t]*$", re.M)
    offenders = []
    for base in ("app.py", "core", "scanners", "reports"):
        path = ROOT / base
        files = [path] if path.is_file() else path.rglob("*.py")
        for f in files:
            if pattern.search(f.read_text()):
                offenders.append(str(f.relative_to(ROOT)))
    assert offenders == []
