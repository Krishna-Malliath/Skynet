from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    # Env vars only (SKYNET_*); never put secrets in code.
    model_config = SettingsConfigDict(env_prefix="SKYNET_")

    env: str = "dev"
    service_name: str = "gateway"
