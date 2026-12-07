"""Guess the server type from the answer to ``GET /`` (02 section 5.2 step 6, section 5.4 item 2).

Fixed rules over the probe's HTTP fields (WP-2: ``Server`` header, redirect host and path,
page title). Device rules (02 section 3) come first, then common web servers. The handling
steps for each type are UI text (WP-6). Nothing matched: ``unknown``.
"""

import re

from app.checker.report import ServerGuess
from app.probe import HttpInfo

UNKNOWN = "unknown"

# (type, field, pattern), first match wins. Patterns are case-insensitive.
_RULES: tuple[tuple[str, str, str], ...] = (
    # Fortinet
    ("fortigate_sslvpn", "location", r"^(?:[^/]*)?/remote/(?:login|saml)"),
    ("fortiweb", "title", r"fortiweb"),
    ("fortiadc", "title", r"fortiadc"),
    ("fortianalyzer", "title", r"fortianalyzer"),
    ("forticlient_ems", "title", r"forticlient\s*(?:endpoint\s*management|ems)"),
    ("fortigate", "title", r"fortigate"),
    # FortiGate's management interface answers with this fixed Server header.
    ("fortigate", "server", r"^x{8}-x{5}$"),
    # Palo Alto
    ("paloalto_globalprotect", "location", r"/global-protect/"),
    ("paloalto_globalprotect", "title", r"globalprotect"),
    ("paloalto", "location", r"/php/login\.php"),
    ("paloalto", "server", r"^pan-os"),
    # Aruba / HPE
    ("aruba_clearpass", "title", r"clearpass"),
    ("aruba_clearpass", "location", r"^(?:[^/]*)?/tips/"),
    ("aruba", "title", r"\baruba\b"),
    # Proxmox VE
    ("proxmox_ve", "server", r"^pve-api-daemon"),
    ("proxmox_ve", "title", r"proxmox virtual environment"),
    # Load balancers and gateways
    ("f5_bigip", "server", r"^big-?ip"),
    ("citrix_netscaler", "title", r"netscaler|citrix gateway"),
    ("citrix_netscaler", "location", r"/vpn/index\.html|/logon/logonpoint/"),
    # Web servers
    ("iis", "server", r"^microsoft-iis"),
    ("nginx", "server", r"^nginx"),
    ("apache", "server", r"^apache"),
)
_COMPILED = tuple((t, f, re.compile(p, re.IGNORECASE)) for t, f, p in _RULES)


def guess_server(http: HttpInfo | None) -> ServerGuess:
    if http is None:
        return ServerGuess(type=UNKNOWN)
    fields = {"server": http.server, "title": http.title, "location": http.location}
    for server_type, name, pattern in _COMPILED:
        value = fields[name]
        if value and pattern.search(value.strip()):
            return ServerGuess(type=server_type, evidence=name)
    return ServerGuess(type=UNKNOWN)
