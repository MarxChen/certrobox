"""Errors of outbound requests. ``code`` is safe to audit and to map to a login-page message."""

# The provider could not be reached in time / at all, or answered with a server error.
EGRESS_TIMEOUT = "sso_idp_timeout"
EGRESS_UNREACHABLE = "sso_idp_unreachable"
EGRESS_IDP_ERROR = "sso_idp_error"
# Refused before connecting (allowlist / address guard / scheme), or the worker is unavailable.
EGRESS_NOT_ALLOWED = "egress_not_allowed"
EGRESS_UNAVAILABLE = "sso_idp_unreachable"

# Chain completion (M2 WP-5, general queue): no worker took the job, or it did not answer in
# time. Per-URL results use the codes in ``app.egress.aia``.
AIA_UNAVAILABLE = "egress_unavailable"
AIA_WAIT_TIMEOUT = "egress_timeout"

# Codes the login page shows explicitly (everything else is the generic "login failed").
VISIBLE_CODES = frozenset({EGRESS_TIMEOUT, EGRESS_UNREACHABLE, EGRESS_IDP_ERROR})


class EgressError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code

    def __reduce__(self) -> tuple[type["EgressError"], tuple[str]]:
        # Travels back from the worker through arq (pickle).
        return (EgressError, (self.code,))
