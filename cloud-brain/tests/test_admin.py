"""Bootstrap CLI. Temp DB only; never prints or logs the password. Fully non-interactive: stdin is
replaced, getpass raises unless a test patches it, and no test depends on the real TTY state."""

import getpass
import io
import logging
import os
import sys
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from gateway import admin
from gateway.models import AuditLog, Base, User
from gateway.security import decrypt_secret, verify_password
from gateway.settings import Settings

from conftest import TEST_PASSWORD

PW = "Correct-horse-9-battery"  # noqa: S105 - synthetic


def _no_prompt(prompt: str = "") -> str:
    raise AssertionError("test would have blocked on a password prompt")


@pytest.fixture
def env(db_url: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    monkeypatch.setenv("SKYNET_DATABASE_URL", db_url)
    monkeypatch.delenv(admin.PASSWORD_FILE_ENV, raising=False)
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))  # never the real stdin
    monkeypatch.setattr(getpass, "getpass", _no_prompt)
    monkeypatch.setattr(admin, "_is_tty", lambda: False)
    eng = create_engine(db_url)
    Base.metadata.create_all(eng)
    eng.dispose()
    f = tmp_path / "pw"
    f.write_text(PW + "\n", encoding="utf-8")
    f.chmod(0o600)  # POSIX: the CLI refuses group/other-readable files
    return f


def _q(db_url: str, stmt: Any) -> list[Any]:
    eng = create_engine(db_url)
    try:
        with Session(eng) as s:
            return list(s.scalars(stmt))
    finally:
        eng.dispose()


def _org(slug: str = "acme") -> int:
    return admin.main(["create-org", "--name", "Acme", "--slug", slug])


def _adm(f: Path, *extra: str, email: str = "boss@acme.example") -> int:
    return admin.main(
        ["create-admin", "--org-slug", "acme", "--email", email, "--password-file", str(f), *extra]
    )


def test_happy_path_and_audit(env: Path, db_url: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert _org() == 0
    assert _adm(env) == 0
    out = capsys.readouterr()
    assert PW not in out.out + out.err and "boss@" not in out.out + out.err
    assert "database: " in out.err and "@" not in out.err  # label only, no credentials
    (u,) = _q(db_url, select(User))
    assert u.role == "admin" and not u.mfa_enabled
    assert verify_password(u.password_hash, PW) and PW not in u.password_hash
    audits = _q(db_url, select(AuditLog).order_by(AuditLog.created_at))
    assert sorted(a.action for a in audits) == ["org.created", "user.created"]
    assert all(a.meta["actor"] == "cli" for a in audits)
    assert PW not in str([a.meta for a in audits])


def test_password_file_via_env(env: Path, monkeypatch: pytest.MonkeyPatch, db_url: str) -> None:
    assert _org() == 0
    monkeypatch.setenv(admin.PASSWORD_FILE_ENV, str(env))
    assert admin.main(["create-admin", "--org-slug", "acme", "--email", "A@Acme.Example"]) == 0
    assert [u.email for u in _q(db_url, select(User))] == ["a@acme.example"]


def test_prompt_never_echoed(
    env: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    assert _org() == 0
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": PW)
    assert admin.main(["create-admin", "--org-slug", "acme", "--email", "x@acme.example"]) == 0
    out = capsys.readouterr()
    assert PW not in out.out + out.err + caplog.text
    answers = iter([PW, PW + "x"])
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": next(answers))
    args = ["create-admin", "--org-slug", "acme", "--email", "y@acme.example", "--allow-additional"]
    assert admin.main(args) == admin.INVALID  # mismatch on repeat


def test_duplicate_email_and_second_admin(env: Path) -> None:
    assert _org() == 0
    assert _org() == admin.EXISTS
    assert _adm(env) == 0
    assert _adm(env) == admin.EXISTS  # same email
    assert _adm(env, email="two@acme.example") == admin.EXISTS  # second admin refused
    assert _adm(env, "--allow-additional", email="two@acme.example") == 0


def test_weak_password_and_org_missing(env: Path, tmp_path: Path, db_url: str) -> None:
    assert _org() == 0
    weak = tmp_path / "weak"
    for bad in ("short1", "a" * 20, "xxChange_Me_xx9", "boss-boss-boss-1"):
        weak.write_text(bad, encoding="utf-8")
        weak.chmod(0o600)
        assert _adm(weak) == admin.INVALID
    assert _q(db_url, select(User)) == []
    args = ["create-admin", "--org-slug", "nope", "--email", "a@b.example"]
    assert admin.main([*args, "--password-file", str(env)]) == admin.NO_ORG
    assert admin.main(["create-org", "--name", "X", "--slug", "Bad Slug"]) == admin.INVALID
    assert _adm(tmp_path / "missing") == admin.INVALID  # unreadable file


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions and symlinks")
def test_password_file_must_be_private_regular_file(env: Path, tmp_path: Path) -> None:
    assert _org() == 0
    env.chmod(0o644)
    assert _adm(env) == admin.INVALID  # group/other readable
    env.chmod(0o600)
    link = tmp_path / "link"
    link.symlink_to(env)
    assert _adm(link) == admin.INVALID  # O_NOFOLLOW
    big = tmp_path / "big"
    big.write_text("x" * 2000, encoding="utf-8")
    big.chmod(0o600)
    assert _adm(big) == admin.INVALID


def test_mfa_needs_tty(
    env: Path,
    monkeypatch: pytest.MonkeyPatch,
    db_url: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert _org() == 0
    assert _adm(env, "--mfa") == admin.REFUSED
    assert _q(db_url, select(User)) == []  # nothing created, nothing printed
    assert "otpauth" not in capsys.readouterr().err
    monkeypatch.setattr(admin, "_is_tty", lambda: True)
    assert _adm(env, "--mfa") == 0
    out = capsys.readouterr()
    assert "otpauth://" in out.err and "otpauth" not in out.out
    (u,) = _q(db_url, select(User))
    assert u.mfa_enabled and u.mfa_secret
    secret = decrypt_secret(Settings.model_validate({}), u.mfa_secret)
    assert secret in out.err and secret not in u.mfa_secret


def test_mfa_print_failure_rolls_back(
    env: Path, monkeypatch: pytest.MonkeyPatch, db_url: str
) -> None:
    assert _org() == 0
    monkeypatch.setattr(admin, "_is_tty", lambda: True)

    def boom(secret: str, email: str) -> None:
        raise BrokenPipeError

    monkeypatch.setattr(admin, "_show_mfa", boom)
    assert _adm(env, "--mfa") == admin.ERROR
    assert _q(db_url, select(User)) == []  # secret never seen, so nothing stored


def test_reset_mfa(
    env: Path,
    monkeypatch: pytest.MonkeyPatch,
    db_url: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert _org() == 0 and _adm(env) == 0
    assert admin.main(["reset-mfa", "--email", "boss@acme.example"]) == admin.REFUSED
    monkeypatch.setattr(admin, "_is_tty", lambda: True)
    assert admin.main(["reset-mfa", "--email", "nobody@acme.example"]) == admin.NO_ORG
    assert admin.main(["reset-mfa", "--email", "boss@acme.example"]) == 0
    assert "otpauth://" in capsys.readouterr().err
    (u,) = _q(db_url, select(User))
    assert u.mfa_enabled and u.mfa_secret and u.mfa_last_step is None
    actions = [a.action for a in _q(db_url, select(AuditLog))]
    assert "user.mfa_reset" in actions


def test_reset_mfa_revokes_existing_sessions(
    env: Path, monkeypatch: pytest.MonkeyPatch, db_url: str
) -> None:
    from datetime import UTC, datetime, timedelta

    from gateway.models import AuthSession

    assert _org() == 0 and _adm(env) == 0
    (u,) = _q(db_url, select(User))
    eng = create_engine(db_url)
    try:
        with Session(eng) as s:
            s.add(AuthSession(user_id=u.id, org_id=u.org_id, mfa=False,
                              expires_at=datetime.now(UTC) + timedelta(days=1)))
            s.commit()
    finally:
        eng.dispose()
    monkeypatch.setattr(admin, "_is_tty", lambda: True)
    assert admin.main(["reset-mfa", "--email", "boss@acme.example"]) == 0
    (sess,) = _q(db_url, select(AuthSession))
    assert sess.revoked_at is not None and sess.revoke_reason == "mfa_reset"


def test_prod_preflight_blocks_bootstrap(
    env: Path, monkeypatch: pytest.MonkeyPatch, db_url: str
) -> None:
    assert _org() == 0
    monkeypatch.setenv("SKYNET_ENV", "prod")  # test settings are weak: must be refused
    assert _adm(env) == admin.ERROR
    assert _q(db_url, select(User)) == []


def test_policy_unit() -> None:
    assert admin.check_password(TEST_PASSWORD, "a@b.example") is None
    assert admin.check_password("x" * 300) == "password_too_long"
