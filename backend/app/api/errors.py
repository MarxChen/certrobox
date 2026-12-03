"""Request validation error responses that never echo client input.

FastAPI's default 422 response carries each pydantic error's ``input`` (for a missing field,
the whole request body) and ``ctx``, so a rejected login or password request would send the
plaintext password back in the response. Only an allowlist of keys is returned instead.
"""

from collections.abc import Iterable, Mapping
from typing import Any

from fastapi import Request, status
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

# Keys of a pydantic error that never contain the submitted value. ``input`` (the value),
# ``ctx`` (may hold the validator's exception) and ``url`` are dropped, and so is any key a
# later pydantic release adds.
SAFE_ERROR_KEYS = ("type", "loc", "msg")


def sanitize_validation_errors(errors: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Each error reduced to ``SAFE_ERROR_KEYS``."""
    return [{key: error[key] for key in SAFE_ERROR_KEYS if key in error} for error in errors]


async def validation_error_handler(_: Request, exc: RequestValidationError) -> JSONResponse:
    detail = sanitize_validation_errors(exc.errors())
    return JSONResponse(
        {"detail": jsonable_encoder(detail)}, status_code=status.HTTP_422_UNPROCESSABLE_CONTENT
    )
