"""SAML response validation (app.sso.saml) against responses signed with xmlsec at test time."""

import base64
import datetime as dt
import uuid
import zlib
from urllib.parse import parse_qs, urlsplit

import pytest

from app.core.config import Settings
from app.sso.config import SamlConfig
from app.sso.saml import (
    SamlError,
    authn_request_url,
    generate_sp_keypair,
    parse_idp_metadata,
    sp_metadata,
    validate_response,
)
from app.sso.urls import saml_acs_url, saml_entity_id
from tests.sso_fixtures import SamlTestIdp, other_keypair

IDP_ID = uuid.UUID("01900000-0000-7000-8000-000000000001")
REQUEST_ID = "ONELOGIN_test_request"


@pytest.fixture(scope="module")
def settings() -> Settings:
    return Settings(public_base_url="https://crx.example.test:8443")


@pytest.fixture(scope="module")
def idp() -> SamlTestIdp:
    return SamlTestIdp()


SP = generate_sp_keypair(IDP_ID)


@pytest.fixture(scope="module")
def config(idp: SamlTestIdp) -> SamlConfig:
    meta = parse_idp_metadata(idp.metadata_xml())
    return SamlConfig(
        idp_entity_id=meta.entity_id,
        idp_sso_url=meta.sso_url,
        idp_certs=meta.certs,
        sp_cert=SP.cert_pem,
    )


def _response(settings: Settings, idp: SamlTestIdp, **kw: object) -> str:
    args: dict[str, object] = {
        "acs": saml_acs_url(settings, IDP_ID),
        "audience": saml_entity_id(settings, IDP_ID),
        "request_id": REQUEST_ID,
        "name_id": "alice@acme.test",
    }
    args.update(kw)
    return idp.response(**args)  # type: ignore[arg-type]


def _reason(settings: Settings, config: SamlConfig, response: str, rid: str = REQUEST_ID) -> str:
    with pytest.raises(SamlError) as exc:
        validate_response(settings, IDP_ID, config, SP.key_pem, response, rid)
    return exc.value.reason


def test_metadata_is_parsed(idp: SamlTestIdp, config: SamlConfig) -> None:
    assert config.idp_entity_id == idp.entity_id
    assert config.idp_sso_url == idp.sso_url
    assert len(config.idp_certs) == 1
    with pytest.raises(ValueError, match="invalid_idp_metadata"):
        parse_idp_metadata("<not-metadata/>")


def test_valid_response(settings: Settings, idp: SamlTestIdp, config: SamlConfig) -> None:
    response = _response(
        settings, idp, attributes={"displayName": ["Alice"], "groups": ["crx-ops", "staff"]}
    )
    result = validate_response(settings, IDP_ID, config, SP.key_pem, response, REQUEST_ID)
    assert result.identity.subject == "alice@acme.test"
    assert result.identity.email == "alice@acme.test"
    assert result.identity.display_name == "Alice"
    assert result.identity.attributes["groups"] == ["crx-ops", "staff"]
    assert result.assertion_id
    assert result.expires_at > dt.datetime.now(dt.UTC)


def test_unsigned_assertion_is_rejected(
    settings: Settings, idp: SamlTestIdp, config: SamlConfig
) -> None:
    assert _reason(settings, config, _response(settings, idp, sign=False)) == (
        "saml_invalid_signature"
    )


def test_wrong_signing_key_is_rejected(
    settings: Settings, idp: SamlTestIdp, config: SamlConfig
) -> None:
    response = _response(settings, idp, sign_with=other_keypair())
    assert _reason(settings, config, response) == "saml_invalid_signature"


def test_tampered_assertion_is_rejected(
    settings: Settings, idp: SamlTestIdp, config: SamlConfig
) -> None:
    xml = base64.b64decode(_response(settings, idp)).decode()
    tampered = xml.replace("alice@acme.test", "admin@acme.test")
    response = base64.b64encode(tampered.encode()).decode()
    assert _reason(settings, config, response) == "saml_invalid_signature"


def test_signature_wrapping_is_rejected(
    settings: Settings, idp: SamlTestIdp, config: SamlConfig
) -> None:
    """A genuinely signed assertion plus a forged unsigned one: never accepted."""
    acs = saml_acs_url(settings, IDP_ID)
    aud = saml_entity_id(settings, IDP_ID)
    good = idp.assertion(acs=acs, audience=aud, request_id=REQUEST_ID, name_id="bob@acme.test")
    forged = idp.assertion(
        acs=acs, audience=aud, request_id=REQUEST_ID, name_id="admin@acme.test", sign=False
    )
    response = _response(settings, idp, assertion=forged + good)
    assert _reason(settings, config, response).startswith("saml_")


def test_wrong_audience(settings: Settings, idp: SamlTestIdp, config: SamlConfig) -> None:
    response = _response(settings, idp, audience="https://other-sp.test")
    assert _reason(settings, config, response) == "saml_audience_mismatch"


def test_wrong_destination(settings: Settings, idp: SamlTestIdp, config: SamlConfig) -> None:
    response = _response(settings, idp, destination="https://evil.test/acs")
    assert _reason(settings, config, response) == "saml_destination_mismatch"


def test_expired_and_not_yet_valid(
    settings: Settings, idp: SamlTestIdp, config: SamlConfig
) -> None:
    now = dt.datetime.now(dt.UTC)
    expired = _response(
        settings,
        idp,
        not_before=now - dt.timedelta(hours=2),
        not_on_or_after=now - dt.timedelta(hours=1),
    )
    reason = _reason(settings, config, expired)
    assert reason in {"saml_expired", "saml_subject_confirmation_invalid"}
    early = _response(
        settings,
        idp,
        not_before=now + dt.timedelta(hours=1),
        not_on_or_after=now + dt.timedelta(hours=2),
    )
    assert _reason(settings, config, early) == "saml_not_yet_valid"


def test_in_response_to(settings: Settings, idp: SamlTestIdp, config: SamlConfig) -> None:
    other = _response(settings, idp, request_id="ONELOGIN_other")
    assert _reason(settings, config, other).startswith("saml_")
    # Unsolicited (IdP-initiated) responses carry no InResponseTo: rejected as well.
    unsolicited = _response(settings, idp, request_id=None)
    assert _reason(settings, config, unsolicited) == "saml_in_response_to_mismatch"


def test_wrong_issuer(settings: Settings, idp: SamlTestIdp, config: SamlConfig) -> None:
    response = _response(settings, idp, issuer="https://evil-idp.test")
    assert _reason(settings, config, response) == "saml_issuer_mismatch"


def test_status_not_success(settings: Settings, idp: SamlTestIdp, config: SamlConfig) -> None:
    response = _response(settings, idp, status="urn:oasis:names:tc:SAML:2.0:status:Requester")
    assert _reason(settings, config, response) == "saml_status_not_success"


def test_garbage(settings: Settings, config: SamlConfig) -> None:
    assert _reason(settings, config, "not base64!!") == "saml_invalid_response"
    assert _reason(settings, config, base64.b64encode(b"<x").decode()) == "saml_invalid_response"


def test_authn_request_is_signed(settings: Settings, config: SamlConfig) -> None:
    cfg = config
    url, request_id = authn_request_url(settings, IDP_ID, cfg, SP.key_pem, "relay-1")
    parts = urlsplit(url)
    assert url.startswith(cfg.idp_sso_url or "")
    query = parse_qs(parts.query)
    assert query["RelayState"] == ["relay-1"]
    assert "Signature" in query
    assert query["SigAlg"] == ["http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"]
    request = zlib.decompress(base64.b64decode(query["SAMLRequest"][0]), -15).decode()
    assert f'ID="{request_id}"' in request
    assert saml_acs_url(settings, IDP_ID) in request


def test_sp_metadata(settings: Settings, config: SamlConfig) -> None:
    xml = sp_metadata(settings, IDP_ID, config, SP.key_pem)
    assert saml_entity_id(settings, IDP_ID) in xml
    assert saml_acs_url(settings, IDP_ID) in xml
    assert "PRIVATE KEY" not in xml
