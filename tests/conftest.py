"""Global pytest hooks for isolated, reproducible test runs."""
import contextlib
import os
import sys
import subprocess

# Must be set before app/scheduler modules initialize background threads.
os.environ.setdefault("SENTINELWP_DISABLE_BACKGROUND", "1")
# No politeness delay between scanner probes in tests (WSA_PROBE_DELAY_MS).
os.environ.setdefault("WSA_PROBE_DELAY_MS", "0")

# Never touch the working database (data/wsa.db): every test session gets a
# throw-away SQLite file, set before config.py is imported anywhere.
# SENTINELWP_TEST_DATABASE_PATH picks a specific file instead.
import shutil  # noqa: E402
import tempfile  # noqa: E402

_TEST_DB_DIR = None
if os.environ.get("SENTINELWP_TEST_DATABASE_PATH"):
    os.environ["WSA_DATABASE_PATH"] = os.environ["SENTINELWP_TEST_DATABASE_PATH"]
else:
    _TEST_DB_DIR = tempfile.mkdtemp(prefix="sentinelwp-tests-")
    os.environ["WSA_DATABASE_PATH"] = os.path.join(_TEST_DB_DIR, "wsa-test.db")

import pytest

_POSTGRES_SCHEMA_READY = False


def pytest_configure(config):
    config.addinivalue_line(
        "markers",
        "real_session_validation: do not auto-provision users for sessions written by tests",
    )
    config.addinivalue_line(
        "markers",
        "allow_network: let the test open connections to non-loopback addresses",
    )
    config.addinivalue_line(
        "markers",
        "allow_background_scans: let start_async_scan run the scan in a real thread",
    )


def _postgres_configured() -> bool:
    url = os.environ.get("DATABASE_URL", os.environ.get("WSA_DATABASE_URL", ""))
    return url.strip().lower().startswith(("postgresql://", "postgres://", "postgresql+"))


def pytest_sessionstart(session):
    """Ensure CI/lab PostgreSQL has Alembic schema before adapter-backed tests run."""
    global _POSTGRES_SCHEMA_READY
    if not _postgres_configured():
        # The session's throw-away SQLite file starts empty: create the schema
        # once, as the working database always had it.
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        if root not in sys.path:
            sys.path.insert(0, root)
        from core import repository
        repository.init_db()
        return
    if _POSTGRES_SCHEMA_READY:
        return
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    subprocess.run(
        [sys.executable, os.path.join(root, "scripts", "run_migrations.py"), "--confirm"],
        cwd=root,
        check=True,
        env=os.environ.copy(),
    )
    _POSTGRES_SCHEMA_READY = True


def _postgres_url_reachable(url: str) -> bool:
    try:
        from sqlalchemy import create_engine, text

        engine = create_engine(url, pool_pre_ping=True)
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        engine.dispose()
        return True
    except Exception:
        return False


def pytest_collection_modifyitems(config, items):
    """Skip Sprint 10 PostgreSQL suites when no integration database is reachable."""
    from tests.postgres_integration import get_sprint10_postgres_url

    if _postgres_url_reachable(get_sprint10_postgres_url()):
        return
    skip = pytest.mark.skip(reason="Sprint 10 PostgreSQL integration URL not reachable")
    for item in items:
        path = item.nodeid.split("::")[0]
        if "test_sprint10_phase" in path:
            item.add_marker(skip)


@pytest.fixture(autouse=True)
def _reset_sqlite_connections():
    yield
    try:
        from core.vulnerability_intelligence import repository as vuln_repo
        if vuln_repo._vuln_conn is not None:
            vuln_repo._vuln_conn.close()
            vuln_repo._vuln_conn = None
    except Exception:
        pass
    try:
        import core.repository as core_repo
        if core_repo._conn is not None:
            core_repo._conn.close()
            core_repo._conn = None
    except Exception:
        pass


def _ensure_session_user(snapshot: dict) -> None:
    """
    The app revalidates every session against the users table. Many tests write
    a session directly (user id, role, tenant) to exercise authorization rules;
    give such a session a matching ACTIVE user (same id, tenant and role) so the
    test keeps exercising the rule it was written for.
    """
    user_id = snapshot.get("user_id")
    tenant_id = snapshot.get("tenant_id")
    if not user_id or not tenant_id:
        return
    try:
        from core import repository
        from core.models import User, UserRole, UserStatus

        role_value = snapshot.get("role") or snapshot.get("user_role")  # legacy key, see session_roles.py
        role = UserRole(role_value) if role_value in ("admin", "analyst", "viewer") else UserRole.VIEWER
        existing = repository.get_user_by_id(user_id)
        if (
            existing is not None
            and existing.tenant_id == tenant_id
            and existing.role == role
            and existing.status == UserStatus.ACTIVE
        ):
            return
        username = existing.username if existing is not None else str(snapshot.get("username") or user_id)
        clash = repository.get_user_by_username(username, tenant_id=tenant_id)
        if clash is not None and clash.id != user_id:
            username = str(user_id)
        repository.save_user(User(
            id=user_id,
            tenant_id=tenant_id,
            username=username,
            password_hash=existing.password_hash if existing is not None else "x",
            email=existing.email if existing is not None else "",
            role=role,
            status=UserStatus.ACTIVE,
        ))
    except Exception:
        # Repository mocked or unavailable: leave the test to its own setup.
        pass


@pytest.fixture(autouse=True)
def _provision_session_users(request, monkeypatch):
    if request.node.get_closest_marker("real_session_validation"):
        yield
        return
    from flask.testing import FlaskClient

    original = FlaskClient.session_transaction

    @contextlib.contextmanager
    def session_transaction(self, *args, **kwargs):
        with original(self, *args, **kwargs) as sess:
            yield sess
            # Real logins always set a tenant; legacy tests that omit it meant the default one.
            if sess.get("user_id") and not sess.get("tenant_id"):
                sess["tenant_id"] = "default-tenant"
            snapshot = dict(sess)
        _ensure_session_user(snapshot)

    monkeypatch.setattr(FlaskClient, "session_transaction", session_transaction)
    yield


# ---------------------------------------------------------------------------
# No real network traffic from the test suite
# ---------------------------------------------------------------------------

class NetworkAccessBlocked(RuntimeError):
    pass


def _is_loopback_target(address) -> bool:
    import ipaddress

    host = address[0] if isinstance(address, tuple) else address
    if not isinstance(host, str):
        return True  # AF_UNIX and friends
    if host in ("localhost", ""):
        return True
    try:
        return ipaddress.ip_address(host.split("%")[0]).is_loopback
    except ValueError:
        return False


@pytest.fixture(autouse=True)
def _block_outbound_network(request, monkeypatch):
    """Fail fast instead of scanning real hosts.

    Connections to loopback (local test servers) are allowed; anything else
    raises NetworkAccessBlocked unless the test is marked allow_network.
    """
    if request.node.get_closest_marker("allow_network"):
        yield
        return
    import socket

    original_connect = socket.socket.connect
    original_connect_ex = socket.socket.connect_ex

    def guarded_connect(sock, address):
        if not _is_loopback_target(address):
            raise NetworkAccessBlocked(f"test tried to connect to {address!r}")
        return original_connect(sock, address)

    def guarded_connect_ex(sock, address):
        if not _is_loopback_target(address):
            raise NetworkAccessBlocked(f"test tried to connect to {address!r}")
        return original_connect_ex(sock, address)

    monkeypatch.setattr(socket.socket, "connect", guarded_connect)
    monkeypatch.setattr(socket.socket, "connect_ex", guarded_connect_ex)
    yield


@pytest.fixture(autouse=True)
def _no_background_scans(request, monkeypatch):
    """Routes that queue a local async scan must not start a real background
    thread: it would run after the test, writing to the shared test database
    while later tests run. Tests that need execution call
    scanners.async_runner._execute_async_scan directly."""
    if request.node.get_closest_marker("allow_background_scans"):
        yield
        return
    from concurrent.futures import Future

    from scanners import async_runner

    def _submit(fn, *args, **kwargs):
        future = Future()
        future.set_result(None)
        return future

    monkeypatch.setattr(async_runner._executor, "submit", _submit)
    yield


def pytest_unconfigure(config):
    """Drop the session's throw-away database."""
    if _TEST_DB_DIR:
        shutil.rmtree(_TEST_DB_DIR, ignore_errors=True)
