"""/ready on a brand-new SQLite file must succeed on the very first request.

The request hook skips schema setup for probes, so the readiness check has to
create the schema itself; otherwise an orchestrator that waits for readiness
before sending traffic would never see the instance become ready.

Runs in a subprocess so the app starts against an empty database file.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

SCRIPT = r"""
import json, sys
from app import app
c = app.test_client()
out = []
for path in ("/ready", "/ready", "/health"):
    r = c.get(path)
    out.append([path, r.status_code, r.get_json()])
print("RESULT " + json.dumps(out))
"""


def test_ready_is_200_on_first_probe_against_a_fresh_sqlite_file(tmp_path):
    db = tmp_path / "fresh.db"
    env = {k: v for k, v in os.environ.items() if k not in ("DATABASE_URL", "WSA_DATABASE_URL")}
    env.update(
        WSA_DATABASE_PATH=str(db),
        SENTINELWP_DISABLE_BACKGROUND="1",
        SCAN_EXECUTION_BACKEND="local",
        PYTHONPATH=str(ROOT),
    )
    proc = subprocess.run([sys.executable, "-c", SCRIPT], cwd=ROOT, env=env,
                          capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, proc.stderr[-2000:]
    line = next(l for l in proc.stdout.splitlines() if l.startswith("RESULT "))
    results = json.loads(line[len("RESULT "):])
    first, second, health = results
    assert first[1] == 200, first
    assert first[2]["status"] == "ready"
    assert first[2]["checks"]["storage_backend"] == "sqlite"
    assert first[2]["checks"]["database"] in ("connected", "initialized")
    assert second[1] == 200
    assert health[1] == 200
    assert db.exists()
