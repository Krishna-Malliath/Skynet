"""Single-run lease on a row of job_leases: one atomic conditional UPDATE, else an INSERT whose
unique-key violation means someone else holds it. Portable (SQLite and Postgres), no advisory
locks. A crashed holder's lease simply expires. Each call commits (use a short, own session).
"""

from datetime import UTC, datetime, timedelta
from typing import Any, cast

from sqlalchemy import delete, or_, update
from sqlalchemy.engine import CursorResult, Result
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from gateway.models import JobLease

SLACK = 60  # seconds: tolerated clock skew between holders


def _n(res: Result[Any]) -> int:
    return int(cast("CursorResult[Any]", res).rowcount)


def acquire(db: Session, name: str, holder: str, ttl: int, now: datetime | None = None) -> bool:
    """True if `holder` now owns the lease (free, expired or already its own); False if locked.
    A lease expiring beyond now + ttl + SLACK can only come from a bad clock: treated as expired.
    """
    now = now or datetime.now(UTC)
    exp = now + timedelta(seconds=ttl)
    took = _n(
        db.execute(
            update(JobLease)
            .where(
                JobLease.name == name,
                or_(
                    JobLease.holder == holder,
                    JobLease.expires_at <= now,
                    JobLease.expires_at > now + timedelta(seconds=ttl + SLACK),
                ),
            )
            .values(holder=holder, expires_at=exp)
        )
    )
    if took:
        db.commit()
        return True
    try:
        db.add(JobLease(name=name, holder=holder, expires_at=exp))
        db.commit()
        return True
    except IntegrityError:  # row exists and is held (or a concurrent first insert won)
        db.rollback()
        return False


def renew(db: Session, name: str, holder: str, ttl: int, now: datetime | None = None) -> bool:
    """Extend our own lease. False = we lost it (expired and taken over): the caller must stop."""
    now = now or datetime.now(UTC)
    ok = _n(
        db.execute(
            update(JobLease)
            .where(JobLease.name == name, JobLease.holder == holder)
            .values(expires_at=now + timedelta(seconds=ttl))
        )
    )
    db.commit()
    return ok == 1


def release(db: Session, name: str, holder: str) -> None:
    db.execute(delete(JobLease).where(JobLease.name == name, JobLease.holder == holder))
    db.commit()
