"""Certificate parsing in a separate, resource-limited process (M2 WP-3).

A PKCS#12 file may keep its private key in an encrypted bag whose own KDF parameters and RSA
size can only be checked after decrypting (docs/decisions.md, M2 WP-2 known limits). Parsing
therefore runs in a child process with CPU time, address space and core dump limits, one
child per import; a crafted file can exhaust its own child but not the API process.

The work never goes through the worker: its queue (Valkey) would hold the uploaded key and
password. The child answers through a pipe with plain bytes and findings; the caller hands the
plaintext private key (PKCS#8 DER) straight to ``app.vault`` and keeps no other copy.

Key generation for self-signed certificates and CSRs (M2 WP-6, ``app.certs.issue``) runs in the
same pool, for the same reasons.
"""

import asyncio
import logging
import multiprocessing
import resource
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from multiprocessing.connection import Connection
from typing import Any

from cryptography.hazmat.primitives import serialization

from app.certs.assess import Assessment, assess
from app.certs.errors import CertImportError, Finding, Severity
from app.certs.limits import ImportLimits
from app.certs.parse import ParsedImport, parse_import, private_key_pkcs8_der

logger = logging.getLogger(__name__)

_OK = "ok"
_RESOURCE = "resource"
_ERROR = "error"


@dataclass(frozen=True)
class ImportRequest:
    files: tuple[bytes, ...] = field(repr=False)
    password: str | None = field(repr=False)
    now: datetime
    expiring_within_days: int | None
    # False for a new version, which may reuse a previous version's key (M2-Q10 (a)).
    require_private_key: bool
    limits: ImportLimits


@dataclass(frozen=True)
class ImportOutcome:
    findings: tuple[Finding, ...]
    leaf_der: bytes | None = None
    # Intermediates from the leaf upwards (``Chain.chain_der``).
    chain_der: tuple[bytes, ...] = ()
    # The upload contained a private key (whether or not the import was accepted).
    has_private_key: bool = False
    # Only for an accepted import: unencrypted PKCS#8 DER, for the vault.
    private_key_der: bytes | None = field(default=None, repr=False)
    formats: tuple[str, ...] = ()

    @property
    def accepted(self) -> bool:
        return self.leaf_der is not None and not any(
            f.severity is Severity.REJECT for f in self.findings
        )


def evaluate(request: ImportRequest) -> ImportOutcome:
    """Parse, check and build the chain (WP-2 ``assess``). Runs inside the child process."""
    try:
        parsed = parse_import(request.files, request.password, request.limits)
    except CertImportError as exc:
        return ImportOutcome((exc.as_finding(),))
    assessment = assess(
        parsed,
        now=request.now,
        expiring_within_days=request.expiring_within_days,
        require_private_key=request.require_private_key,
        limits=request.limits,
    )
    return outcome_of(parsed, assessment)


def outcome_of(parsed: ParsedImport, assessment: Assessment) -> ImportOutcome:
    """The pipe-safe result of an assessment; the key only when the import is accepted."""
    leaf = assessment.leaf
    outcome = ImportOutcome(
        findings=assessment.findings,
        leaf_der=None if leaf is None else leaf.public_bytes(serialization.Encoding.DER),
        chain_der=() if assessment.chain is None else tuple(assessment.chain.chain_der),
        has_private_key=parsed.private_key is not None,
        formats=parsed.formats,
    )
    if outcome.accepted and parsed.private_key is not None:
        return ImportOutcome(
            findings=outcome.findings,
            leaf_der=outcome.leaf_der,
            chain_der=outcome.chain_der,
            has_private_key=True,
            private_key_der=private_key_pkcs8_der(parsed.private_key),
            formats=outcome.formats,
        )
    return outcome


class ParserBusy(Exception):
    """Every parsing slot is in use; the client may retry."""


class ParseResourceLimit(Exception):
    """The child exceeded its CPU time, memory or wall-clock limit."""


class ParseFailed(Exception):
    """The child raised an unexpected error (only its type name is logged)."""


def _apply_limits(cpu_seconds: int, memory_bytes: int) -> None:
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    # SIGXCPU at the soft limit, SIGKILL one second later.
    resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds + 1))
    resource.setrlimit(resource.RLIMIT_AS, (memory_bytes, memory_bytes))


def _child(
    conn: Connection, work: Callable[[Any], Any], cpu_seconds: int, memory_bytes: int
) -> None:
    try:
        _apply_limits(cpu_seconds, memory_bytes)
        payload = conn.recv()
        try:
            result = work(payload)
        except MemoryError:
            conn.send((_RESOURCE, None))
            return
        except Exception as exc:  # reported by type only, never by message
            conn.send((_ERROR, type(exc).__name__))
            return
        conn.send((_OK, result))
    finally:
        conn.close()


class CertParser:
    """Runs ``work(payload)`` in a fresh child process, at most ``workers`` at a time."""

    def __init__(self, workers: int, cpu_seconds: int, memory_mb: int) -> None:
        self._workers = workers
        self._cpu_seconds = cpu_seconds
        self._memory_bytes = memory_mb * 1024 * 1024
        # CPU time is not wall time: a child waiting on a busy host still gets this long.
        self._wall_seconds = cpu_seconds * 2 + 10
        self._active = 0
        # forkserver: children never fork the threaded API process itself.
        self._mp = multiprocessing.get_context("forkserver")
        self._mp.set_forkserver_preload([__name__])

    @classmethod
    def from_settings(cls, settings: Any) -> "CertParser":
        return cls(
            settings.cert_parse_workers,
            settings.cert_parse_cpu_seconds,
            settings.cert_parse_memory_mb,
        )

    async def evaluate(self, request: ImportRequest) -> ImportOutcome:
        result: ImportOutcome = await self.run(evaluate, request)
        return result

    async def run(self, work: Callable[[Any], Any], payload: object) -> Any:
        # The event loop is single-threaded, so this check-and-increment cannot race.
        if self._active >= self._workers:
            raise ParserBusy
        self._active += 1
        try:
            return await asyncio.to_thread(self._run_blocking, work, payload)
        finally:
            self._active -= 1

    def _run_blocking(self, work: Callable[[Any], Any], payload: object) -> Any:
        parent, child = self._mp.Pipe(duplex=True)
        proc = self._mp.Process(
            target=_child,
            args=(child, work, self._cpu_seconds, self._memory_bytes),
            daemon=True,
        )
        proc.start()
        child.close()
        try:
            parent.send(payload)
            if not parent.poll(self._wall_seconds):
                raise ParseResourceLimit
            try:
                status, value = parent.recv()
            except EOFError:
                # Killed before answering (SIGXCPU / SIGKILL at the CPU limit).
                raise ParseResourceLimit from None
        finally:
            parent.close()
            if proc.is_alive():
                proc.kill()
            proc.join(5)
        if status == _OK:
            return value
        if status == _RESOURCE:
            raise ParseResourceLimit
        logger.error("certificate parsing failed in the child process: %s", value)
        raise ParseFailed
