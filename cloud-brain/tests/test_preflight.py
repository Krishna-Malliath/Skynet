import base64
from typing import Any

import pytest
from pydantic import SecretStr

from gateway import preflight
from gateway.app import create_app
from gateway.settings import Settings

from conftest import TEST_MFA_KEY

JWT = "Vq3x9LmZ0pRt7YdKbW2nHs8Uc5Ae1Gf4JiOl6TyXrEhNvBzMk"  # noqa: S105 - synthetic, 50 chars
PG = "postgresql+psycopg://u:p@db/x"
GOOD: dict[str, Any] = {
    "env": "prod",
    "jwt_secret": JWT,
    "mfa_encryption_key": TEST_MFA_KEY,
    "database_url": "postgresql+psycopg://u:p@db:5432/x?sslmode=verify-full",
    "redis_url": "rediss://:Rp7qLm2Zx9Vb4Nc8Kd3Wt6Yh@redis:6379/0",
    "rule_signing_key": base64.b64encode(bytes(range(32))).decode(),
    "rule_signing_key_id": "k1",
}


def _s(**kw: Any) -> Settings:
    return Settings.model_validate({**GOOD, **kw})


def test_good_prod_passes_and_app_boots() -> None:
    assert preflight.problems(_s()) == []
    create_app(_s())


@pytest.mark.parametrize(
    ("over", "label"),
    [
        ({"jwt_secret": "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6"}, "jwt_secret_weak"),  # short
        ({"jwt_secret": "x" * 64}, "jwt_secret_weak"),  # no diversity
        ({"jwt_secret": "my-secret-" + "Zq8Lm" * 10}, "jwt_secret_weak"),
        ({"rule_signing_key": None, "rule_signing_key_id": None}, "rule_signing_key_missing"),
        (
            {"trusted_proxies": ["10.0.0.0/8"], "trusted_proxy_hops": 0},
            "trusted_proxy_config_inconsistent",
        ),
        ({"database_url": "sqlite:///x.db"}, "database_url_sqlite"),
        ({"rollout_soak_seconds": 0}, "rollout_soak_too_low"),
        ({"rollout_soak_seconds": 59}, "rollout_soak_too_low"),
        ({"redis_url": "redis://:Rp7qLm2Zx9Vb4Nc8Kd3Wt6Yh@redis:6379/0"}, "redis_not_tls"),
        ({"redis_url": "rediss://:short@redis:6379/0"}, "redis_password_short"),
        ({"database_url": "postgresql+psycopg://u:p@db/x"}, "database_sslmode_weak"),
        ({"database_url": PG + "?sslmode=require"}, "database_sslmode_weak"),
        ({"database_url": PG + "?sslmode=verify-ca"}, "database_sslmode_weak"),  # no rootcert
        (
            {"redis_url": GOOD["redis_url"] + "?ssl_cert_reqs=none"},
            "redis_tls_unverified",
        ),
        ({"redis_url": GOOD["redis_url"] + "?ssl_check_hostname=false"}, "redis_tls_unverified"),
        ({"env": "test", "database_url": "sqlite:///x.db"}, "database_url_sqlite"),
    ],
)
def test_prod_refuses(over: dict[str, Any], label: str) -> None:
    s = _s(**over)
    assert label in preflight.problems(s)
    with pytest.raises(RuntimeError, match=label) as e:
        create_app(s)
    assert "postgresql" not in str(e.value) and "Vq3x" not in str(e.value)


def test_insecure_transport_opt_out() -> None:
    s = _s(
        allow_insecure_transport=True,
        redis_url="redis://:Rp7qLm2Zx9Vb4Nc8Kd3Wt6Yh@redis:6379/0",
        database_url="postgresql+psycopg://u:p@db/x",
    )
    assert preflight.problems(s) == []


def test_redis_password_and_docs() -> None:
    s = _s()
    s.redis_url = SecretStr("redis://redis:6379/0")  # bypasses the validator on purpose
    assert "redis_password_missing" in preflight.problems(s)

    class A:  # app stand-in with docs on
        docs_url, redoc_url, openapi_url = "/docs", None, None

    assert "docs_enabled" in preflight.problems(_s(), A())


def test_dev_is_exempt_and_cli(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert preflight.problems(_s(env="dev", database_url="sqlite:///x.db")) == []
    monkeypatch.setenv("SKYNET_ENV", "prod")
    monkeypatch.setenv("SKYNET_JWT_SECRET", JWT)
    monkeypatch.setenv("SKYNET_DATABASE_URL", "sqlite:///x.db")
    monkeypatch.setenv("SKYNET_REDIS_URL", GOOD["redis_url"])
    monkeypatch.setenv("SKYNET_ALLOW_INSECURE_TRANSPORT", "false")
    monkeypatch.delenv("SKYNET_RULE_SIGNING_KEY", raising=False)
    assert preflight.main() == 1
    out = capsys.readouterr().out
    assert "database_url_sqlite" in out and "x.db" not in out


def test_verify_ca_with_rootcert_and_test_env_enforced() -> None:
    ok = _s(database_url="postgresql+psycopg://u:p@db/x?sslmode=verify-ca&sslrootcert=/ca.pem")
    assert preflight.problems(ok) == []
    assert preflight.problems(_s(env="test", jwt_secret="weak" * 12)) == ["jwt_secret_weak"]
