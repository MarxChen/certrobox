"""Outbound connections on behalf of the API, made only by the worker.

The API container has no route out (design: only the worker is on crx_egress). When a login
needs a provider (OIDC discovery, JWKS, token exchange; later LDAP bind or RADIUS), the API
sends a *purpose* plus the source's id over the dedicated ``crx:auth`` queue — never a URL.
The worker derives the target from the stored configuration, checks it against the allowlist
built from the configured sources (``targets``) and the address guard (``guard``), then
connects. Kinds other than HTTP (``tcp`` for LDAP, ``udp`` for RADIUS) plug into the same
target / allowlist / handler structure.
"""
