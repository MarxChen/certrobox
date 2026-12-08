"""Push plumbing without a database (M4 WP-2b): the built-in agent's policy from ``.env``
(W2-f, W2-g), object short names, what goes over the queue (M4-Q02), and the worker and
scheduler registrations."""

import ipaddress
import logging
import uuid
from typing import Any

import pytest
from pydantic import SecretStr
from redis.exceptions import ConnectionError as RedisConnectionError

from app.agent.channel import LocalChannel
from app.agent.protocol import JobType
from app.connectors.devices import DeviceRegistry
from app.core.config import Settings
from app.egress.jobs import EgressDeps
from app.push import queue
from app.push.run import JOB_DEADLINE, JOB_TIMEOUT_SECONDS, PushDeps, agent_policy, local_agent
from app.push.run import short_name as short
from app.push.sweep import STALE_RUNNING
from app.scheduler import enqueue_job
from app.worker import _log_agent_policy, build_workers

ip = ipaddress.ip_address


def _settings(**values: Any) -> Settings:
    return Settings(db_password=SecretStr("x"), **values)


def test_no_device_network_means_no_device() -> None:
    policy = agent_policy(_settings())
    for address in ("10.16.0.5", "172.16.0.9", "8.8.8.8"):
        assert not policy.allows(ip(address))
    assert policy.fault_injection is False
    assert policy.accepts_job_type(JobType.PUSH)
    assert policy.accepts_job_type(JobType.CLEANUP)


def test_device_networks_and_the_address_guard() -> None:
    policy = agent_policy(
        _settings(
            agent_device_networks="10.16.0.0/24,172.16.0.0/24",
            docker_network="10.77.77.0/24",
        )
    )
    assert policy.allows(ip("10.16.0.5"))
    assert policy.allows(ip("172.16.0.200"))
    assert policy.allows(ip("::ffff:10.16.0.7"))
    assert not policy.allows(ip("10.16.1.5"))
    assert not policy.allows(ip("8.8.8.8"))
    # The guard still applies inside an allowed network.
    wide = agent_policy(
        _settings(agent_device_networks="10.77.0.0/16", docker_network="10.77.77.0/24")
    )
    assert wide.allows(ip("10.77.1.1"))
    assert not wide.allows(ip("10.77.77.5"))
    assert agent_policy(_settings(agent_fault_injection=True)).fault_injection is True


def test_worker_logs_networks_and_fault_injection(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.INFO, logger="app.worker"):
        _log_agent_policy(_settings())
        _log_agent_policy(
            _settings(agent_device_networks="10.16.0.0/24", agent_fault_injection=True)
        )
    text = caplog.text
    assert "no device networks configured" in text
    assert "device networks 10.16.0.0/24" in text
    assert "FAULT INJECTION IS ON" in text


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("www.example.com", "www.example.com"),
        ("*.example.com", "star.example.com"),
        ("  VPN 憑證 (2026)  ", "VPN-2026"),
        ("---", "cert"),
        ("a" * 80, "a" * 48),
    ],
)
def test_short_name(name: str, expected: str) -> None:
    assert short(name) == expected


async def test_queue_carries_only_the_job_id() -> None:
    seen: list[tuple[str, tuple[Any, ...], dict[str, Any]]] = []

    class FakeRedis:
        async def enqueue_job(self, name: str, *args: Any, **options: Any) -> object | None:
            seen.append((name, args, options))
            return object() if len(seen) == 1 else None

    job_id = uuid.uuid4()
    assert await queue.enqueue_push(FakeRedis(), job_id, "trace-1") is True  # type: ignore[arg-type]
    [(name, args, options)] = seen
    assert name == queue.PUSH_JOB_NAME
    assert args == ({"id": str(job_id), "trace_id": "trace-1"},)
    assert options == {"_job_id": f"push:{job_id}", "_expires": queue.PUSH_EXPIRES_SECONDS}
    # arq refuses a second job with the same id.
    assert await queue.enqueue_push(FakeRedis(), job_id, None) is False  # type: ignore[arg-type]


async def test_scheduler_housekeeping_survives_a_queue_outage() -> None:
    seen: list[tuple[str, dict[str, Any]]] = []

    class FakeRedis:
        async def enqueue_job(self, name: str, **options: Any) -> object:
            seen.append((name, options))
            return object()

    class DownRedis:
        async def enqueue_job(self, *_: Any, **__: Any) -> object:
            raise RedisConnectionError("down")

    assert await enqueue_job(FakeRedis(), queue.SWEEP_JOB_NAME, 300) is True  # type: ignore[arg-type]
    assert seen == [(queue.SWEEP_JOB_NAME, {"_expires": 300})]
    assert await enqueue_job(DownRedis(), queue.CLEANUP_JOB_NAME, 3600) is False  # type: ignore[arg-type]


def test_worker_registers_push_jobs() -> None:
    settings = _settings()
    deps = EgressDeps(sessionmaker=None, vault=None, settings=settings)  # type: ignore[arg-type]
    push_deps = PushDeps(
        sessionmaker=None,  # type: ignore[arg-type]
        vault=None,
        settings=settings,
        devices=DeviceRegistry(),
        channel=LocalChannel(local_agent(settings)),
    )
    general, auth = build_workers(settings, deps, push_deps)
    for name in (queue.PUSH_JOB_NAME, queue.SWEEP_JOB_NAME, queue.CLEANUP_JOB_NAME):
        assert name in general.functions
        assert name not in auth.functions
        assert general.functions[name].max_tries == 1
    assert general.functions[queue.PUSH_JOB_NAME].timeout_s == JOB_TIMEOUT_SECONDS
    # The job may run past the agent's deadline (rollback, its check), and is stopped before
    # the sweep would call it lost.
    assert JOB_DEADLINE.total_seconds() < JOB_TIMEOUT_SECONDS < STALE_RUNNING.total_seconds()
