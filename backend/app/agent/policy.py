"""The crx-agent's local policy (v5 "crx-agent 本地政策", M4-Q11).

- Only job types it knows and is allowed to run.
- Only the target's registered addresses (management and confirmation), and only inside the
  allowed device networks when any are configured; never an address the platform's guard
  blocks (loopback, link-local and metadata, the platform's Docker range ...).
- Fault injection only when switched on (W1-e).

The address guard is passed in (``blocked``) rather than imported: ``app.egress.guard`` reads
the console's settings, which an agent outside the console (M5) does not have. In mode A the
worker passes ``app.egress.aia.address_blocked`` and the networks from ``.env`` (WP-2).
"""

import ipaddress
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from app.agent.protocol import JobType

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
Blocked = Callable[[IPAddress], bool]
Resolver = Callable[[str, int], Awaitable[list[IPAddress]]]

KNOWN_JOB_TYPES = frozenset(JobType)


def normalize(ip: IPAddress) -> IPAddress:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


@dataclass(frozen=True)
class AgentPolicy:
    blocked: Blocked
    # Empty: no network restriction beyond ``blocked``.
    device_networks: tuple[IPNetwork, ...] = ()
    job_types: frozenset[str] = frozenset({JobType.PUSH.value})
    fault_injection: bool = False

    def accepts_job_type(self, job_type: str) -> bool:
        return job_type in KNOWN_JOB_TYPES and job_type in self.job_types

    def allows(self, ip: IPAddress) -> bool:
        ip = normalize(ip)
        if self.blocked(ip):
            return False
        if not self.device_networks:
            return True
        return any(ip.version == net.version and ip in net for net in self.device_networks)
