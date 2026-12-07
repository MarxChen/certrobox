"""Real published trust store lists (M3 WP-1). Needs the internet: run only when asked,
``uv run pytest -m lab tests/test_truststore_lab.py`` (on crx-dev; the cloud sandbox cannot
reach these hosts).

Downloads each platform's list from its fixed URL through the same guarded fetch the worker
uses, and parses it. Nothing is stored.
"""

import pytest

from app.core.config import Settings
from app.egress import aia
from app.egress.guard import system_resolver
from app.models import TrustPlatform
from app.truststore import sources
from app.truststore.refresh import FETCH_TIMEOUT_SECONDS, SOURCE_URLS

pytestmark = pytest.mark.lab

LIMIT = 16 * 1024 * 1024


@pytest.mark.parametrize("platform", list(TrustPlatform))
async def test_real_list_parses(platform: TrustPlatform) -> None:
    settings = Settings(master_key_file=None)
    body = await aia.fetch(
        SOURCE_URLS[platform],
        settings,
        system_resolver,
        max_bytes=LIMIT,
        timeout_seconds=FETCH_TIMEOUT_SECONDS,
    )
    parsed = sources.parse(platform, body, max_bytes=LIMIT)
    # Shown with -s, for the crx-dev report.
    print(
        f"{platform.value}: {len(body)} bytes, {len(parsed.roots)} roots, "
        f"{parsed.skipped} skipped, {parsed.invalid} invalid"
    )
    assert len(parsed.roots) >= 50
    assert parsed.invalid == 0
