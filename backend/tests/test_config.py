import pytest

from app.core.config import Settings

PASSWORD = "s3cr3t-p@ss/word"  # noqa: S105 - test-only value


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
