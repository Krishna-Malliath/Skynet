import ipaddress
from typing import Annotated, Any, Self
from urllib.parse import urlsplit

from cryptography.fernet import Fernet
from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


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
    # Rate-limit store; the password lives inside the URL (redis://:pw@host:6379/0).
    redis_url: SecretStr
    # Proxies in front of the app whose X-Forwarded-For entries are trusted (0 = ignore header).
    trusted_proxy_hops: int = Field(default=0, ge=0, le=5)
    # CIDRs of those proxies (env: comma-separated). X-Forwarded-For is honored only when the
    # direct peer is inside one; empty = never trust it.
    trusted_proxies: Annotated[list[str], NoDecode] = Field(default_factory=list)
    rate_ip_per_minute: int = Field(default=10, ge=1, le=1000)  # all attempts, per IP/endpoint
    rate_fail_limit: int = Field(default=5, ge=1, le=1000)  # FAILED attempts per account
    rate_fail_window_seconds: int = Field(default=900, ge=60, le=86_400)
    # FAILED attempts per account from ALL sources; tripping it blocks the account for everyone.
    rate_fail_global_limit: int = Field(default=15, ge=1, le=10_000)
    # Sensor API (per IP: failed key attempts; per sensor: successful requests).
    rate_sensor_fail_per_minute: int = Field(default=20, ge=1, le=1000)
    rate_sensor_heartbeat_per_minute: int = Field(default=6, ge=1, le=600)
    rate_sensor_events_per_minute: int = Field(default=60, ge=1, le=6000)
    sensor_max_body_bytes: int = Field(default=1_048_576, ge=1024, le=5_242_880)  # events cap
    sensor_body_timeout_seconds: int = Field(default=10, ge=1, le=60)  # whole body read
    sensor_events_per_day: int = Field(default=200_000, ge=1, le=100_000_000)  # per asset
    # Threat-intel ingestion (job only). Optional key, sent ONLY in the NVD request header.
    nvd_api_key: SecretStr | None = None
    intel_max_rows_per_run: int = Field(default=50_000, ge=1, le=1_000_000)  # all feeds together
    intel_max_response_bytes: int = Field(default=8_388_608, ge=1024, le=67_108_864)  # per fetch
    intel_http_timeout_seconds: int = Field(default=20, ge=1, le=120)  # connect/read, per fetch
    intel_fetch_deadline_seconds: int = Field(default=60, ge=5, le=600)  # wall clock per fetch
    # Optional AbuseIPDB key, sent ONLY in the `Key` header; without it that feed is disabled.
    abuseipdb_api_key: SecretStr | None = None
    # Scheduler (python -m gateway.intel serve). Per-feed fetch intervals in seconds (5 min..24 h).
    intel_interval_cisa_kev: int = Field(default=3600, ge=300, le=86_400)
    intel_interval_nvd: int = Field(default=900, ge=300, le=86_400)
    intel_interval_urlhaus: int = Field(default=3600, ge=300, le=86_400)
    intel_interval_abuseipdb: int = Field(default=86_400, ge=300, le=86_400)
    intel_tick_seconds: int = Field(default=30, ge=5, le=600)  # how often "what is due?" runs
    intel_lease_ttl_seconds: int = Field(default=900, ge=60, le=3600)  # renewed per fetch/batch
    # Extra domains/IPs (env: comma-separated) that may never become indicators; subdomains too.
    # ADDS to the built-in set (normalize.PROTECTED_BUILTIN), which applies whatever this says.
    protected_domains: Annotated[list[str], NoDecode] = Field(default_factory=list)
    # Rules API: write/read requests per user per minute; max request body (content <= 4 KB, but
    # JSON escapes can expand it up to 6x).
    rate_rules_write_per_minute: int = Field(default=60, ge=1, le=6000)
    rate_rules_read_per_minute: int = Field(default=600, ge=1, le=60_000)
    rules_max_body_bytes: int = Field(default=32_768, ge=4096, le=262_144)
    jwt_ttl_minutes: int = Field(default=15, ge=1, le=60)  # security-architecture doc: 15 min

    @field_validator("nvd_api_key", "abuseipdb_api_key", mode="before")
    @classmethod
    def _blank_key_is_none(cls, v: Any) -> Any:
        return None if v is None or (isinstance(v, str) and not v.strip()) else v

    @field_validator("protected_domains", mode="before")
    @classmethod
    def _split_protected(cls, v: Any) -> Any:
        if isinstance(v, str):
            v = v.split(",")
        return [p.strip().lower().rstrip(".") for p in v if p.strip()] if isinstance(v, list) else v

    @field_validator("trusted_proxies", mode="before")
    @classmethod
    def _split_proxies(cls, v: Any) -> Any:
        if isinstance(v, str):
            return [p.strip() for p in v.split(",") if p.strip()]
        return v

    @model_validator(mode="after")
    def _valid_proxies(self) -> Self:
        for cidr in self.trusted_proxies:
            try:
                net = ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                raise ValueError(f"trusted_proxies entry is not a CIDR: {cidr!r}") from None
            if net.prefixlen == 0:
                raise ValueError(f"trusted_proxies entry trusts every address: {cidr!r}")
        if self.trusted_proxy_hops > 0 and not self.trusted_proxies:
            raise ValueError("trusted_proxy_hops > 0 requires trusted_proxies")
        return self

    @model_validator(mode="after")
    def _global_cap_covers_bucket_cap(self) -> Self:
        if self.rate_fail_global_limit < self.rate_fail_limit:
            raise ValueError("rate_fail_global_limit must be >= rate_fail_limit")
        return self

    @model_validator(mode="after")
    def _lease_outlives_a_fetch(self) -> Self:
        need = 2 * self.intel_fetch_deadline_seconds + self.intel_http_timeout_seconds + 30
        if self.intel_lease_ttl_seconds <= need:
            raise ValueError(
                f"intel_lease_ttl_seconds must be > 2*intel_fetch_deadline_seconds + "
                f"intel_http_timeout_seconds + 30 ({need})"
            )
        return self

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

    @model_validator(mode="after")
    def _valid_redis_url(self) -> Self:
        raw = self.redis_url.get_secret_value()
        url = urlsplit(raw)
        if url.scheme not in ("redis", "rediss") or not url.hostname:
            raise ValueError("redis_url must be a redis:// or rediss:// URL with a host")
        if self.env != "dev" and (not url.password or "change_me" in raw.lower()):
            raise ValueError("redis_url needs a real password outside dev")
        return self
