"""External account sources: per-type configuration, SAML and OIDC protocol handling, the
mapping from a verified external identity to an account, and the SSO login state.

Shared by every type (and by LDAP / RADIUS later): ``config.RoleMapping``, ``identity``,
``secrets`` and the account mapping in ``app.auth.providers.external``.
"""
