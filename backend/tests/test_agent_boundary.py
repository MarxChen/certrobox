"""Module boundary of the crx-agent and the Connectors (D3, M4 WP-1).

They depend on neither the API nor the database: an agent outside the console (M5) has
neither. Checked in a fresh interpreter, so modules other tests loaded do not count.
"""

import json
import subprocess
import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]
FORBIDDEN = ("app.api", "app.db", "app.models", "app.core", "app.auth", "app.audit", "app.vault")
FORBIDDEN_PACKAGES = ("sqlalchemy", "asyncpg", "fastapi", "alembic", "arq")

CODE = """
import json, sys
import app.agent.channel, app.agent.runner, app.connectors
print(json.dumps(sorted(sys.modules)))
"""


def test_agent_and_connectors_load_no_api_or_database_code() -> None:
    out = subprocess.run(  # noqa: S603 - fixed arguments
        [sys.executable, "-c", CODE],
        cwd=BACKEND,
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )
    loaded = json.loads(out.stdout.strip().splitlines()[-1])
    bad = [
        name
        for name in loaded
        if any(name == f or name.startswith(f + ".") for f in FORBIDDEN + FORBIDDEN_PACKAGES)
    ]
    assert bad == []
