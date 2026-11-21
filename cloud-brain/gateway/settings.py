from typing import Self

from cryptography.fernet import Fernet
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
    # Required Fernet key (AES-128-CBC + HMAC) that encrypts TOTP secrets at rest.
    mfa_encryption_key: SecretStr = Field(min_length=32)
    jwt_ttl_minutes: int = Field(default=15, ge=1, le=60)  # security-architecture doc: 15 min

    @model_validator(mode="after")
    def _no_placeholder_secret(self) -> Self:
        if self.env != "dev" and "change_me" in self.jwt_secret.get_secret_value().lower():
            raise ValueError("jwt_secret is a placeholder; set a real secret outside dev")
        return self

    @model_validator(mode="after")
    def _valid_mfa_key(self) -> Self:
        key = self.mfa_encryption_key.get_secret_value()
        if self.env != "dev" and "change_me" in key.lower():
            raise ValueError("mfa_encryption_key is a placeholder; set a real key outside dev")
        try:
            Fernet(key)
        except ValueError:
            raise ValueError("mfa_encryption_key is not a valid Fernet key") from None
        return self
