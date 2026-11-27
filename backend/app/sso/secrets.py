"""Secrets of an external account source, sealed in one vault blob per source.

The purpose string binds the blob to its row: copied into another source it does not decrypt.
Values never leave this module except to the code that uses them (SAML signing, the OIDC
token request in the worker); the API only reports which ones are set.
"""

import json
import uuid
from typing import Any

from app.models import TenantIdp
from app.sso.config import SECRET_MODELS, TypeSecrets
from app.vault import Vault


class SecretsUnavailableError(Exception):
    """The vault is not configured, so secrets can be neither stored nor read."""


def _purpose(idp_id: uuid.UUID) -> str:
    return f"tenant_idp.secrets:{idp_id}"


def open_secrets(vault: Vault | None, idp: TenantIdp) -> TypeSecrets:
    model = SECRET_MODELS[idp.type]
    if idp.secrets_enc is None:
        return model()
    if vault is None:
        raise SecretsUnavailableError
    data: dict[str, Any] = json.loads(vault.decrypt(idp.secrets_enc, _purpose(idp.id)))
    return model.model_validate(data)


def seal_secrets(vault: Vault | None, idp: TenantIdp, secrets: TypeSecrets) -> None:
    """Store ``secrets`` on ``idp`` (which must already have an id) and record which are set."""
    values = {k: v for k, v in secrets.model_dump().items() if v}
    if not values:
        idp.secrets_enc = None
        idp.secrets_set = []
        return
    if vault is None:
        raise SecretsUnavailableError
    idp.secrets_enc = vault.encrypt(json.dumps(values).encode(), _purpose(idp.id))
    idp.secrets_set = sorted(values)
