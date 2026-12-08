import pytest

from app.core.config import Settings

PASSWORD = "s3cr3t-p@ss/word"


@pytest.fixture
def settings(monkeypatch: pytest.MonkeyPatch) -> Settings:
    monkeypatch.setenv("CRX_DB_HOST", "db.internal")
    monkeypatch.setenv("CRX_DB_PORT", "5433")
    monkeypatch.setenv("CRX_DB_NAME", "crx")
    monkeypatch.setenv("CRX_DB_USER", "crx_user")
    monkeypatch.setenv("CRX_DB_PASSWORD", PASSWORD)
    return Settings()


def test_database_url_is_built_from_env(settings: Settings) -> None:
    url = settings.database_url
    assert url.drivername == "postgresql+asyncpg"
    assert url.host == "db.internal"
    assert url.port == 5433
    assert url.database == "crx"
    assert url.username == "crx_user"
    assert url.password == PASSWORD


def test_password_never_rendered(settings: Settings) -> None:
    assert PASSWORD not in repr(settings)
    assert PASSWORD not in str(settings)
    assert PASSWORD not in str(settings.database_url)
    assert PASSWORD not in repr(settings.database_url)


def test_certificate_import_defaults(settings: Settings) -> None:
    # Private key upload stays off unless the deployment turns it on (M2-Q13).
    assert settings.cert_key_upload_enabled is False
    assert settings.cert_parse_workers == 2
    assert settings.cert_parse_cpu_seconds == 30
    assert settings.cert_parse_memory_mb == 1536


def test_certificate_import_switch_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CRX_CERT_KEY_UPLOAD_ENABLED", "true")
    monkeypatch.setenv("CRX_CERT_PARSE_WORKERS", "0")
    with pytest.raises(ValueError, match="cert_parse_workers"):
        Settings()
    monkeypatch.setenv("CRX_CERT_PARSE_WORKERS", "4")
    configured = Settings()
    assert configured.cert_key_upload_enabled is True
    assert configured.cert_parse_workers == 4


def test_private_key_download_switch(monkeypatch: pytest.MonkeyPatch) -> None:
    # Off unless the deployment turns it on, independently of upload (M2-Q13c).
    monkeypatch.setenv("CRX_CERT_KEY_UPLOAD_ENABLED", "true")
    assert Settings().cert_key_download_enabled is False
    monkeypatch.setenv("CRX_CERT_KEY_DOWNLOAD_ENABLED", "true")
    assert Settings().cert_key_download_enabled is True


def test_agent_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    # Defaults (M4 WP-2b): no device network (W2-f: nothing allowed), no fault injection.
    defaults = Settings()
    assert defaults.agent_device_networks == ()
    assert defaults.agent_fault_injection is False
    monkeypatch.setenv("CRX_AGENT_DEVICE_NETWORKS", "10.16.0.0/24, 172.16.0.0/24")
    monkeypatch.setenv("CRX_AGENT_FAULT_INJECTION", "true")
    configured = Settings()
    assert [str(n) for n in configured.agent_device_networks] == [
        "10.16.0.0/24",
        "172.16.0.0/24",
    ]
    assert configured.agent_fault_injection is True
    monkeypatch.setenv("CRX_AGENT_DEVICE_NETWORKS", "10.16.0.5/24")
    with pytest.raises(ValueError, match="host bits"):
        Settings()
