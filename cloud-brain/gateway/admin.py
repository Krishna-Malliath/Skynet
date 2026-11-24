"""Operator CLI for first-run bootstrap (NOT an HTTP endpoint, never reachable from the network).

    python -m gateway.admin create-org --name "Acme" --slug acme
    python -m gateway.admin create-admin --org-slug acme --email admin@example.com [--mfa]
    python -m gateway.admin reset-mfa --email admin@example.com   (lost authenticator; needs a TTY)

Password: prompt (getpass, asked twice), or a file via --password-file / SKYNET_ADMIN_PASSWORD_FILE.
Never an argument or a plain env value. Output is fixed labels only: no password/hash/email.
Exit codes: 0 ok, 2 usage, 3 invalid input / weak password, 4 org or user not found,
5 already exists, 6 refused (MFA needs a TTY), 7 configuration, preflight or database error.
"""

import argparse
import getpass
import os
import re
import stat
import sys
import uuid

import pyotp
from sqlalchemy import create_engine, select
from sqlalchemy.engine import make_url
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from gateway.auth import revoke_user_sessions
from gateway.models import AuditLog, Organization, User
from gateway.preflight import problems
from gateway.security import encrypt_secret, hash_password
from gateway.settings import Settings

OK, INVALID, NO_ORG, EXISTS, REFUSED, ERROR = 0, 3, 4, 5, 6, 7
PASSWORD_FILE_ENV = "SKYNET_ADMIN_PASSWORD_FILE"  # noqa: S105 - env var NAME, not a secret
MIN_PASSWORD, MAX_PASSWORD = 12, 256  # max matches LoginIn.password
MAX_FILE = 1024
_SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{1,98}$")
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def check_password(password: str, email: str = "") -> str | None:
    """Policy label of the first violated rule, or None. The API has no policy yet; this is it."""
    if len(password) < MIN_PASSWORD:
        return "password_too_short"
    if len(password) > MAX_PASSWORD:
        return "password_too_long"
    if len(set(password)) < 5:
        return "password_too_repetitive"
    low = password.lower()
    local = email.split("@")[0].lower()
    if "change_me" in low or "password" in low or (len(local) >= 3 and local in low):
        return "password_guessable"
    return None


def _fail(label: str, code: int) -> int:
    print(f"error: {label}", file=sys.stderr)
    return code


def _read_file(path: str) -> str:
    """Open without following a symlink, check the SAME fd, capped read from it."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("password_file_not_regular")
        if os.name == "posix" and st.st_mode & 0o077:
            raise ValueError("password_file_permissions")  # group/other can read it
        if st.st_size > MAX_FILE:
            raise ValueError("password_file_too_large")
        data = os.read(fd, MAX_FILE + 1)
    finally:
        os.close(fd)
    if len(data) > MAX_FILE:
        raise ValueError("password_file_too_large")
    return data.decode("utf-8").rstrip("\r\n")


def _read_password(file: str | None) -> str:
    path = file or os.environ.get(PASSWORD_FILE_ENV)
    if path:
        return _read_file(path)
    first = getpass.getpass("Password: ")
    if first != getpass.getpass("Repeat password: "):
        raise ValueError("password_mismatch")
    return first


def _is_tty() -> bool:
    return sys.stderr.isatty() and sys.stdin.isatty()


def _show_mfa(secret: str, email: str) -> None:
    uri = pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name="SKYNET")
    print(f"MFA secret; store it now, it is not shown again: {uri}", file=sys.stderr, flush=True)


def _audit(
    db: Session, org_id: uuid.UUID, action: str, kind: str, rid: uuid.UUID, **meta: object
) -> None:
    db.add(
        AuditLog(
            org_id=org_id,
            action=action,
            resource_type=kind,
            resource_id=rid,
            meta={"actor": "cli", **meta},
        )
    )


def create_org(db: Session, name: str, slug: str) -> int:
    if not name.strip() or len(name) > 255 or not _SLUG.match(slug):
        return _fail("invalid_org", INVALID)
    if db.scalar(select(Organization.id).where(Organization.slug == slug)) is not None:
        return _fail("org_exists", EXISTS)
    org = Organization(name=name.strip(), slug=slug)
    db.add(org)
    db.flush()
    _audit(db, org.id, "org.created", "organization", org.id)
    db.commit()
    print("org created")
    return OK


def create_admin(
    db: Session,
    settings: Settings,
    org_slug: str,
    email: str,
    password: str,
    mfa: bool,
    allow_additional: bool,
) -> int:
    email = email.strip().lower()
    if len(email) > 255 or not _EMAIL.match(email):
        return _fail("invalid_email", INVALID)
    label = check_password(password, email)
    if label:
        return _fail(label, INVALID)
    # row lock serialises concurrent bootstraps of one org (no-op on SQLite); users.email is UNIQUE
    org = db.scalar(select(Organization).where(Organization.slug == org_slug).with_for_update())
    if org is None:
        return _fail("org_not_found", NO_ORG)
    if db.scalar(select(User.id).where(User.email == email)) is not None:
        return _fail("email_exists", EXISTS)
    if not allow_additional and db.scalar(
        select(User.id).where(User.org_id == org.id, User.role == "admin")
    ):
        return _fail("admin_exists", EXISTS)
    user = User(org_id=org.id, email=email, password_hash=hash_password(password), role="admin")
    secret = pyotp.random_base32() if mfa else None
    if secret:
        user.mfa_secret = encrypt_secret(settings, secret)
        user.mfa_enabled = True
    db.add(user)
    db.flush()
    _audit(
        db, org.id, "user.created", "user", user.id,
        role="admin", mfa=mfa, additional=allow_additional,
    )
    if secret:  # shown BEFORE the commit: if it cannot be shown, nothing is stored
        try:
            _show_mfa(secret, email)
        except OSError:
            db.rollback()
            return _fail("mfa_secret_not_shown", ERROR)
    db.commit()
    print("admin created")
    return OK


def reset_mfa(db: Session, settings: Settings, email: str) -> int:
    user = db.scalar(select(User).where(User.email == email.strip().lower()).with_for_update())
    if user is None:
        return _fail("user_not_found", NO_ORG)
    secret = pyotp.random_base32()
    user.mfa_secret = encrypt_secret(settings, secret)
    user.mfa_enabled = True
    user.mfa_last_step = None
    user.mfa_failed_count = 0
    user.mfa_locked_until = None
    revoke_user_sessions(db, user.id, "mfa_reset")  # old sessions must not survive the reset
    _audit(db, user.org_id, "user.mfa_reset", "user", user.id)
    try:
        _show_mfa(secret, user.email)
    except OSError:
        db.rollback()
        return _fail("mfa_secret_not_shown", ERROR)
    db.commit()
    print("mfa reset")
    return OK


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m gateway.admin")
    sub = ap.add_subparsers(dest="cmd", required=True)
    co = sub.add_parser("create-org")
    co.add_argument("--name", required=True)
    co.add_argument("--slug", required=True)
    ca = sub.add_parser("create-admin")
    ca.add_argument("--org-slug", required=True)
    ca.add_argument("--email", required=True)
    ca.add_argument("--password-file", default=None)
    ca.add_argument("--mfa", action="store_true")
    ca.add_argument("--allow-additional", action="store_true")
    sub.add_parser("reset-mfa").add_argument("--email", required=True)
    args = ap.parse_args(argv)  # argparse exits 2 on usage errors
    if (args.cmd == "reset-mfa" or getattr(args, "mfa", False)) and not _is_tty():
        return _fail("mfa_requires_tty", REFUSED)  # the secret would land in a pipe or log
    try:
        settings = Settings()
    except ValueError:  # pydantic errors can echo values: fixed label only
        return _fail("invalid_settings", ERROR)
    found = problems(settings)  # prod only: never bootstrap a deployment that would not boot
    if found:
        return _fail("preflight_failed: " + ", ".join(found), ERROR)
    try:
        password = _read_password(args.password_file) if args.cmd == "create-admin" else ""
    except (OSError, EOFError, UnicodeError):
        return _fail("password_unreadable", INVALID)
    except ValueError as e:  # only the fixed labels raised by _read_password
        return _fail(str(e), INVALID)
    url = make_url(settings.database_url.get_secret_value())
    print(f"database: {url.host or 'local'}/{url.database}", file=sys.stderr)  # no credentials
    engine = create_engine(url, hide_parameters=True)
    try:
        with Session(engine, expire_on_commit=False) as db:
            if args.cmd == "create-org":
                return create_org(db, args.name, args.slug)
            if args.cmd == "reset-mfa":
                return reset_mfa(db, settings, args.email)
            return create_admin(
                db, settings, args.org_slug, args.email, password, args.mfa, args.allow_additional
            )
    except SQLAlchemyError:  # never the exception text: it can carry the DB URL
        return _fail("database_error", ERROR)
    finally:
        engine.dispose()


if __name__ == "__main__":
    sys.exit(main())
