"""Redis fixed-window limiter for auth endpoints.

Per-account failures use reserve-before-verify (hit, then release on success), in two tiers:
per (account, source bucket) and per account globally (see gateway/auth.py).
Atomicity: INCR + EXPIRE NX + TTL run in one MULTI/EXEC, so a key never exists without a TTL
and the window is anchored at the first hit (not extended by later ones). Needs Redis >= 7.
Keys hold only a keyed hash (HMAC-SHA256) of the subject (email / user id) or the client IP;
never raw emails, passwords or codes. FAIL CLOSED: any Redis error raises RateLimitUnavailable
(the app maps it to a generic 503), because skipping the limit would reopen brute force.
"""

import contextlib
import hashlib
import hmac
import ipaddress
from collections.abc import Sequence
from dataclasses import dataclass

from fastapi import Request
from redis import Redis
from redis.exceptions import RedisError


class RateLimitUnavailable(Exception):
    """Redis unreachable or erroring; callers must refuse the request."""


@dataclass(frozen=True)
class Decision:
    allowed: bool
    remaining: int
    retry_after: int  # seconds until the window resets, always >= 1


class RateLimiter:
    def __init__(self, client: Redis, hmac_key: bytes) -> None:
        self._r = client
        self._key = hmac_key

    @classmethod
    def from_url(cls, url: str, hmac_key: bytes) -> "RateLimiter":
        # Lazy: no connection until first use. Short timeouts so an outage fails fast (503).
        client = Redis.from_url(
            url, decode_responses=True, socket_timeout=1.0, socket_connect_timeout=1.0
        )
        return cls(client, hmac_key)

    def subject(self, value: str) -> str:
        """Keyed hash of an identifier: unknown and known emails map to keys identically."""
        mac = hmac.new(self._key, b"rl-subject:" + value.strip().lower().encode(), hashlib.sha256)
        return mac.hexdigest()[:32]

    def _incr(self, key: str, window: int) -> tuple[int, int]:
        try:
            pipe = self._r.pipeline(transaction=True)
            pipe.incr(key)
            pipe.expire(key, window, nx=True)
            pipe.ttl(key)
            count, _, ttl = pipe.execute()
        except RedisError as exc:
            raise RateLimitUnavailable from exc
        return int(count), max(int(ttl), 1)

    def hit(self, key: str, limit: int, window: int) -> Decision:
        """Count this attempt atomically, then report whether it is within the limit.

        Also the per-account RESERVE: call before verifying, `release` on success.
        """
        count, ttl = self._incr(key, window)
        return Decision(count <= limit, max(limit - count, 0), ttl)

    def add(self, key: str, n: int, limit: int, window: int) -> Decision:
        """Count n units at once (INCRBY, window anchored at the first add), within limit?

        A refused add stays counted (no refund): an over-quota counter just stays over until reset.
        """
        try:
            pipe = self._r.pipeline(transaction=True)
            pipe.incrby(key, n)
            pipe.expire(key, window, nx=True)
            pipe.ttl(key)
            count, _, ttl = pipe.execute()
        except RedisError as exc:
            raise RateLimitUnavailable from exc
        return Decision(int(count) <= limit, max(limit - int(count), 0), max(int(ttl), 1))

    def release(self, key: str) -> None:
        """Give a reserved attempt back (DECR; DEL at <= 0 so a key never lingers without a TTL).

        shortcut: DECR then DEL is not atomic; a concurrent INCR landing between them is lost
        (one extra attempt for one window). Upgrade to a Lua script if that matters.
        """
        try:
            if int(self._r.decr(key)) <= 0:
                self._r.delete(key)
        except RedisError as exc:
            raise RateLimitUnavailable from exc

    def ping(self) -> None:
        """Readiness: Redis reachable and >= 7 (EXPIRE NX). Raises RateLimitUnavailable."""
        try:
            self._r.ping()
            version = str(self._r.info("server")["redis_version"])
        except (RedisError, KeyError) as exc:
            raise RateLimitUnavailable from exc
        try:
            major = int(version.split(".")[0])
        except ValueError as exc:
            raise RateLimitUnavailable(f"unparseable redis version {version!r}") from exc
        if major < 7:
            raise RateLimitUnavailable(f"redis {major} < 7")

    def first(self, key: str, ttl: int) -> bool:
        """True only for the first caller within ttl (used to dedupe audit rows)."""
        try:
            return bool(self._r.set(key, "1", nx=True, ex=max(ttl, 1)))
        except RedisError as exc:
            raise RateLimitUnavailable from exc


def _canon(raw: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Parse, dropping an IPv6 zone id and unmapping ::ffff:a.b.c.d to a.b.c.d."""
    addr = ipaddress.ip_address(raw.strip().split("%", 1)[0])
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        return addr.ipv4_mapped
    return addr


def _xff_addr(raw: str) -> str:
    """Strip a port or brackets from an X-Forwarded-For entry: 1.2.3.4:80, [::1], [::1]:443."""
    raw = raw.strip()
    if raw.startswith("["):
        return raw[1:].split("]", 1)[0]
    return raw.split(":", 1)[0] if raw.count(":") == 1 else raw


def _ip_key(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    """IPv6 is keyed on its /64 (one subscriber owns a whole /64), so rotating inside it is free."""
    if isinstance(addr, ipaddress.IPv6Address):
        return str(ipaddress.ip_network((addr, 64), strict=False))
    return str(addr)


def source_bucket(ip: str) -> str:
    """client_ip() output reduced to its failure bucket: IPv4 /24, IPv6 /48 (IP key stays /64)."""
    try:
        net = ipaddress.ip_network(ip, strict=False)  # plain IPv4, or an IPv6 "/64" string
    except ValueError:  # the "unknown" peer: already a bucket
        return ip
    prefix = 24 if net.version == 4 else 48
    return str(ipaddress.ip_network((net.network_address, prefix), strict=False))


def client_ip(request: Request, trusted_hops: int, trusted_proxies: Sequence[str] = ()) -> str:
    """Peer address, or the Nth-from-right X-Forwarded-For entry when the peer is a trusted proxy.

    X-Forwarded-For is honored only if hops > 0 AND the direct peer is inside trusted_proxies
    (CIDR strings; empty = never trust). Never the leftmost entry (client-controlled).
    """
    peer_raw = request.client.host if request.client else "unknown"
    try:
        peer = _canon(peer_raw)
    except ValueError:
        return peer_raw
    nets = (ipaddress.ip_network(n, strict=False) for n in trusted_proxies)
    if trusted_hops > 0 and any(peer in net for net in nets):
        xff = request.headers.getlist("x-forwarded-for")
        parts = [_xff_addr(p) for h in xff for p in h.split(",") if p.strip()]
        if len(parts) >= trusted_hops:  # fewer: request did not come through all the proxies
            with contextlib.suppress(ValueError):  # junk entry: fall back to the peer
                return _ip_key(_canon(parts[-trusted_hops]))
    return _ip_key(peer)
