"""Records the device API answers of a lab run (M4 closing plan FX-a, approved 2026-12-10).

Off unless ``CRX_LAB_RECORD=<directory>`` is set. Then every HTTP exchange the Connectors make
through ``PinnedTransport`` is written to ``<directory>/<device>/<nnnn>.json``: the method,
path, query, status, content type and the response body, plus the test step that made it.
Request bodies are never written (they carry private keys and one-time passwords), nor are
headers (the token).

The output is raw: it holds lab addresses, host names and certificates. Only what
``scripts/desensitize_fixtures.py`` makes of it leaves crx-dev; the names to replace are written
to ``<directory>/<device>/_replace.json`` for that script.
"""

import contextlib
import itertools
import json
import os
from collections.abc import Iterator, Mapping
from pathlib import Path

import httpx

from app.connectors.pinned_http import PinnedTransport

ENV = "CRX_LAB_RECORD"


@contextlib.contextmanager
def recording(device: str, replace: Mapping[str, str]) -> Iterator[None]:
    """Record while the block runs; ``replace`` maps lab names (host, address, node) to the
    placeholders the desensitizing script puts in their place."""
    directory = os.environ.get(ENV)
    if not directory:
        yield
        return
    out = Path(directory) / device
    out.mkdir(parents=True, exist_ok=True)
    (out / "_replace.json").write_text(json.dumps(dict(replace), indent=1))
    original = PinnedTransport.handle_async_request
    counter = itertools.count(len(list(out.glob("[0-9]*.json"))) + 1)

    async def handle(self: PinnedTransport, request: httpx.Request) -> httpx.Response:
        response = await original(self, request)
        body = await response.aread()
        entry = {
            "seq": next(counter),
            "test": os.environ.get("PYTEST_CURRENT_TEST", ""),
            "method": request.method,
            "path": request.url.path,
            "query": request.url.query.decode("ascii", "replace"),
            "status": response.status_code,
            "content_type": response.headers.get("content-type", ""),
            "body": body.decode("utf-8", "replace"),
        }
        (out / f"{entry['seq']:04d}.json").write_text(
            json.dumps(entry, ensure_ascii=False, indent=1)
        )
        # The body is read: hand back a plain copy (no content-encoding to decode again).
        return httpx.Response(
            response.status_code,
            headers={"content-type": entry["content_type"]} if entry["content_type"] else {},
            content=body,
            request=request,
        )

    PinnedTransport.handle_async_request = handle  # type: ignore[method-assign]
    try:
        yield
    finally:
        PinnedTransport.handle_async_request = original  # type: ignore[method-assign]
