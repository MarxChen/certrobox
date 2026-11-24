"""Application settings, read from environment variables (prefix ``CRX_``)."""

from functools import lru_cache

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import URL


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="CRX_", extra="ignore")

    log_level: str = "INFO"

    db_host: str = "postgres"
    db_port: int = 5432
    db_name: str = "certrobox"
    db_user: str = "certrobox"
    # SecretStr keeps the password out of repr/str and therefore out of logs.
    db_password: SecretStr = SecretStr("")

    valkey_host: str = "valkey"
    valkey_port: int = 6379
    valkey_db: int = 0

    @property
    def database_url(self) -> URL:
        """SQLAlchemy URL for asyncpg. ``URL`` masks the password when rendered."""
        return URL.create(
            drivername="postgresql+asyncpg",
            username=self.db_user,
            password=self.db_password.get_secret_value(),
            host=self.db_host,
            port=self.db_port,
            database=self.db_name,
        )


@lru_cache
def get_settings() -> Settings:
    return Settings()
