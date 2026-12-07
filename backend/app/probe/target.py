"""What to probe, from the text a user types (02 §5.1).

Accepted forms (``https://`` and a trailing path are ignored, so a pasted URL works):

- ``example.com``, ``example.com:8443``
- ``example.com@192.0.2.10``, ``example.com@192.0.2.10:8443``, ``example.com@[2001:db8::1]:8443``
  (connect to that address only, still sending the name as SNI)
- ``192.0.2.10``, ``192.0.2.10:8443``, ``2001:db8::1``, ``[2001:db8::1]:8443`` (no SNI)

Internationalized names become their ASCII (punycode) form, IDNA 2008 with UTS #46 mapping.
Wildcards and lists are expanded by the caller (WP-4), never here.
"""

import ipaddress
import re
from dataclasses import dataclass

import idna

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

DEFAULT_PORT = 443
TARGET_MAX = 300
HOST_MAX = 253
INVALID_TARGET = "probe_invalid_target"

_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_PORT = re.compile(r"^[0-9]{1,5}$")


class TargetError(ValueError):
    def __init__(self, code: str = INVALID_TARGET) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class Target:
    """``host`` is an ASCII name or an IP literal; ``ip`` pins the address to connect to."""

    host: str
    port: int = DEFAULT_PORT
    ip: IPAddress | None = None

    @property
    def host_ip(self) -> IPAddress | None:
        """The host itself when it is an IP literal."""
        try:
            return ipaddress.ip_address(self.host)
        except ValueError:
            return None

    @property
    def sni(self) -> str | None:
        """Server name to send; none for an IP literal (TLS forbids addresses in SNI)."""
        return None if self.host_ip is not None else self.host

    def display(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        text = f"{host}:{self.port}"
        if self.ip is not None:
            text += f" ({self.ip})"
        return text


def _port(text: str) -> int:
    if not _PORT.match(text):
        raise TargetError
    port = int(text)
    if not 1 <= port <= 65535:
        raise TargetError
    return port


def _ip(text: str) -> IPAddress:
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        raise TargetError from None
    if isinstance(ip, ipaddress.IPv6Address) and ip.scope_id:
        raise TargetError
    return ip


def _split_address(text: str) -> tuple[str, int | None]:
    """``a.b.c.d``, ``a.b.c.d:p``, ``[v6]``, ``[v6]:p``, ``v6`` -> (address, port)."""
    if text.startswith("["):
        end = text.find("]")
        if end < 0:
            raise TargetError
        rest = text[end + 1 :]
        if rest and not rest.startswith(":"):
            raise TargetError
        return text[1:end], _port(rest[1:]) if rest else None
    if text.count(":") > 1:  # a bare IPv6 address, no port
        return text, None
    if ":" in text:
        address, port = text.rsplit(":", 1)
        return address, _port(port)
    return text, None


def normalize_host(text: str) -> str:
    """An ASCII host name, lower case, without the trailing dot; raises TargetError."""
    name = text.strip().rstrip(".")
    if not name or "*" in name:
        raise TargetError
    try:
        ascii_name = idna.encode(name, uts46=True).decode("ascii")
    except (idna.IDNAError, UnicodeError):
        raise TargetError from None
    ascii_name = ascii_name.lower()
    if len(ascii_name) > HOST_MAX or not all(_LABEL.match(p) for p in ascii_name.split(".")):
        raise TargetError
    return ascii_name


def parse_target(text: str) -> Target:
    raw = text.strip()
    if not raw or len(raw) > TARGET_MAX or any(c.isspace() for c in raw):
        raise TargetError
    lower = raw.lower()
    if lower.startswith("https://"):
        raw = raw[len("https://") :]
    elif "://" in raw:
        raise TargetError
    raw = raw.split("/", 1)[0]
    if not raw:
        raise TargetError

    if "@" in raw:
        name_part, address_part = raw.split("@", 1)
        if ":" in name_part or not address_part:
            raise TargetError
        address, port = _split_address(address_part)
        return Target(host=normalize_host(name_part), port=port or DEFAULT_PORT, ip=_ip(address))

    host, port = _split_address(raw)
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        _ip(host)
        return Target(host=str(literal), port=port or DEFAULT_PORT)
    if host.startswith("[") or ":" in host:
        raise TargetError
    return Target(host=normalize_host(host), port=port or DEFAULT_PORT)
