from typing import Self

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    # Env vars only (SKYNET_*); never put secrets in code.
    model_config = SettingsConfigDict(env_prefix="SKYNET_")

    env: str = "dev"
    service_name: str = "gateway"
    # Required, no default: Settings() raises if missing. SecretStr keeps it out of repr/logs.
    jwt_secret: SecretStr = Field(min_length=32)
    database_url: SecretStr  # embeds the DB password; read only at engine creation
    jwt_ttl_minutes: int = Field(default=15, ge=1, le=60)  # security-architecture doc: 15 min

    @model_validator(mode="after")
    def _no_placeholder_secret(self) -> Self:
        if self.env != "dev" and "change_me" in self.jwt_secret.get_secret_value().lower():
            raise ValueError("jwt_secret is a placeholder; set a real secret outside dev")
        return self
