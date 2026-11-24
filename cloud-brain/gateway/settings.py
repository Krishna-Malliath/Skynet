import base64
import binascii
import ipaddress
from typing import Annotated, Any, Literal, Self
from urllib.parse import urlsplit

from cryptography.fernet import Fernet
from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


class Settings(BaseSettings):
    # Env vars only (SKYNET_*); never put secrets in code.
    model_config = SettingsConfigDict(env_prefix="SKYNET_")

    env: Literal["dev", "test", "prod"] = "prod"  # unset = prod: the strict checks apply
    service_name: str = "gateway"
    # Required, no default: Settings() raises if missing. SecretStr keeps it out of repr/logs.
    jwt_secret: SecretStr = Field(min_length=32)
    database_url: SecretStr  # embeds the DB password; read only at engine creation
    # Required Fernet key (AES-128-CBC + HMAC) that encrypts TOTP secrets at rest.
    mfa_encryption_key: SecretStr = Field(min_length=32)
    # Rate-limit store; the password lives inside the URL (redis://:pw@host:6379/0).
    redis_url: SecretStr
    # prod preflight demands rediss:// and postgres sslmode=require; true waives both (for a
    # private network such as the compose backend network). Never set it for a public path.
    allow_insecure_transport: bool = False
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
    rate_dashboard_read_per_minute: int = Field(default=30, ge=1, le=60_000)  # per user
    rate_dashboard_org_per_minute: int = Field(default=300, ge=1, le=600_000)  # per org
    rules_max_body_bytes: int = Field(default=32_768, ge=4096, le=262_144)
    # Rule deployment. Signing key = base64 of a 32-byte Ed25519 seed (env only). Without it the
    # app still boots, but deployment endpoints answer 503. Replace with KMS/Vault later.
    rule_signing_key: SecretStr | None = None
    rule_signing_key_id: str | None = Field(default=None, pattern=r"^[A-Za-z0-9._-]{1,64}$")
    rule_bundle_ttl_hours: int = Field(default=168, ge=1, le=720)  # bundle lifetime (7 days)
    rollout_canary_percent: int = Field(default=5, ge=1, le=50)  # stage 1 (canary)
    rollout_second_percent: int = Field(default=25, ge=2, le=90)  # stage 2 (rolling); then 100
    # Auto-rollback: failed acks / all acks in a canary or rolling stage above this ratio, once at
    # least rollout_min_sample acks arrived.
    rollout_failure_ratio: float = Field(default=0.2, gt=0, le=1, allow_inf_nan=False)
    rollout_min_sample: int = Field(default=3, ge=1, le=1000)
    killswitch_cooldown_hours: int = Field(default=24, ge=0, le=720)  # trigger may self-release
    rollout_min_remaining_hours: int = Field(default=24, ge=1, le=720)  # promote needs this left
    rollout_min_applied: int = Field(default=1, ge=1, le=1000)  # distinct applied acks per stage
    # min time in a stage; 0 only for tests (ADR-005)
    rollout_soak_seconds: int = Field(default=300, ge=0, le=604_800)
    # a node counts for rollout gates only if its asset is this old and has sent a heartbeat
    rollout_min_node_age_seconds: int = Field(default=3600, ge=0, le=2_592_000)
    # share of the stage cohort that must have applied before promotion (ADR-005)
    rollout_min_ack_fraction: float = Field(default=0.5, gt=0, le=1, allow_inf_nan=False)
    rollout_min_failed_nodes: int = Field(default=2, ge=1, le=1000)  # auto-rollback floor
    rate_deploy_write_per_minute: int = Field(default=20, ge=1, le=6000)  # per admin
    rate_sensor_deploy_per_minute: int = Field(default=12, ge=1, le=600)  # per node: pull + ack
    jwt_ttl_minutes: int = Field(default=15, ge=1, le=60)  # security-architecture doc: 15 min
    # Refresh tokens (ADR-002): absolute session life, idle timeout per token, rate limits.
    refresh_ttl_days: int = Field(default=7, ge=1, le=30)
    refresh_idle_hours: int = Field(default=24, ge=1, le=720)
    rate_refresh_ip_per_minute: int = Field(default=60, ge=1, le=6000)  # per IP, all attempts
    rate_refresh_family_per_minute: int = Field(default=6, ge=1, le=600)  # per login session
    # Used refresh token replayed within this many seconds (child still unused) = lost response:
    # plain 401, family kept. 0 disables (every replay revokes the family).
    refresh_grace_seconds: int = Field(default=10, ge=0, le=300)
    max_sessions_per_user: int = Field(default=20, ge=1, le=1000)  # oldest login is revoked
    # Access tokens without `sid` (minted before refresh tokens existed). Default refuses them;
    # set true only for ONE token lifetime when upgrading a deployment that has live sessions.
    allow_sidless_access_tokens: bool = False
    # AI rule writer (gateway/ai). The key comes from env only; without it the feature answers 503
    # and the app still boots. Orgs opt in themselves (organizations.ai_rule_writer_enabled).
    anthropic_api_key: SecretStr | None = None
    ai_model: str = Field(default="claude-sonnet-5-5", pattern=r"^[A-Za-z0-9._-]{1,64}$")
    ai_max_candidates: int = Field(default=5, ge=1, le=20)  # hard cap per run
    ai_max_rule_bytes: int = Field(default=1024, ge=64, le=4096)  # tighter than MAX_CONTENT
    ai_min_literal_chars: int = Field(default=8, ge=4, le=64)  # specificity floor of a match
    ai_max_events: int = Field(default=40, ge=1, le=200)  # events put in the prompt
    ai_max_window_days: int = Field(default=7, ge=1, le=90)  # events window of one run
    ai_max_input_chars: int = Field(default=24_000, ge=1000, le=200_000)  # prompt hard cap
    ai_max_output_tokens: int = Field(default=1500, ge=100, le=4096)
    ai_http_timeout_seconds: int = Field(default=30, ge=1, le=120)  # connect/read
    ai_run_deadline_seconds: int = Field(default=60, ge=5, le=300)  # wall clock of the call
    ai_max_response_bytes: int = Field(default=262_144, ge=1024, le=2_097_152)
    ai_match_budget_chars: int = Field(default=20_000, ge=1000, le=1_000_000)  # per candidate
    ai_match_deadline_seconds: int = Field(default=5, ge=1, le=60)  # per run, rule matching
    ai_max_concurrent_runs: int = Field(default=4, ge=1, le=64)  # process-wide model calls
    ai_rate_user_per_hour: int = Field(default=10, ge=1, le=1000)
    ai_rate_org_per_hour: int = Field(default=30, ge=1, le=10_000)
    rate_ai_read_per_minute: int = Field(default=120, ge=1, le=60_000)
    ai_daily_runs_cap: int = Field(default=50, ge=1, le=10_000)  # ceiling an admin may set
    ai_daily_tokens_cap: int = Field(default=500_000, ge=1000, le=50_000_000)
    # URL path prefixes (env: comma-separated) an AI rule may never mention.
    ai_protected_paths: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: [
            "/healthz", "/health", "/robots.txt", "/favicon.ico", "/.well-known",
        ]
    )

    @field_validator(
        "nvd_api_key", "abuseipdb_api_key", "rule_signing_key", "anthropic_api_key", mode="before"
    )
    @classmethod
    def _blank_key_is_none(cls, v: Any) -> Any:
        return None if v is None or (isinstance(v, str) and not v.strip()) else v

    @field_validator("protected_domains", mode="before")
    @classmethod
    def _split_protected(cls, v: Any) -> Any:
        if isinstance(v, str):
            v = v.split(",")
        return [p.strip().lower().rstrip(".") for p in v if p.strip()] if isinstance(v, list) else v

    @field_validator("ai_protected_paths", mode="before")
    @classmethod
    def _split_paths(cls, v: Any) -> Any:
        if isinstance(v, str):
            v = v.split(",")
        return [p.strip().lower() for p in v if p.strip()] if isinstance(v, list) else v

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
    def _valid_signing_key(self) -> Self:
        if self.rule_bundle_ttl_hours <= self.rollout_min_remaining_hours:
            raise ValueError("rule_bundle_ttl_hours must exceed rollout_min_remaining_hours")
        if self.rule_signing_key is None:
            return self
        try:
            seed = base64.b64decode(self.rule_signing_key.get_secret_value(), validate=True)
        except (binascii.Error, ValueError):
            raise ValueError("rule_signing_key is not valid base64") from None
        if len(seed) != 32:
            raise ValueError("rule_signing_key must be a base64 32-byte Ed25519 seed")
        if self.rule_signing_key_id is None:
            raise ValueError("rule_signing_key requires rule_signing_key_id")
        return self

    @model_validator(mode="after")
    def _stages_ascend(self) -> Self:
        if self.rollout_canary_percent >= self.rollout_second_percent:
            raise ValueError("rollout_canary_percent must be < rollout_second_percent")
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
