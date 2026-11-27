# One image for api / worker / scheduler / migrate; the command differs per service.
FROM ghcr.io/astral-sh/uv:0.13.9 AS uv

FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PROJECT_ENVIRONMENT=/opt/venv \
    PATH="/opt/venv/bin:$PATH"

COPY --from=uv /uv /usr/local/bin/uv

WORKDIR /app

COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --no-install-project

# SAML signatures: the xmlsec wheel links libxmlsec1 / libxml2 statically. Fail the build if
# it cannot load or if its libxml2 differs from lxml's (python3-saml passes lxml trees to it).
RUN python -c "import lxml.etree as e, xmlsec; \
assert xmlsec.get_libxml_version() == e.LIBXML_VERSION, (xmlsec.get_libxml_version(), e.LIBXML_VERSION)"

COPY alembic.ini ./
COPY alembic ./alembic
COPY app ./app

RUN useradd --system --uid 10001 --no-create-home crx
USER crx

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
