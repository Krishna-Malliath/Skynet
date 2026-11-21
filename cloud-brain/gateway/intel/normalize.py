"""Strict normalization of UNTRUSTED feed records. Anything that fails is dropped by the adapter.

A poisoned feed must not be able to make us block internal ranges, localhost, or garbage, so IPs
must be globally routable, hosts must be real multi-label domains or public IPs, and every string
is stripped of control/bidi/zero-width characters and length-bounded.
"""

import ipaddress
import re
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal, Self
from urllib.parse import urlsplit, urlunsplit

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, model_validator

from gateway.textclean import clean

Clean = Annotated[str, BeforeValidator(clean)]
Severity = Literal["low", "medium", "high", "critical"]
IndicatorType = Literal["ip", "domain", "url", "hash"]

MAX_VALUE = 2048
MAX_TAGS = 20
MIN_DATE = datetime(2000, 1, 1, tzinfo=UTC)
_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_HEX = re.compile(r"^[0-9a-f]+$")
_BAD_SUFFIX = (".localhost", ".local", ".internal", ".lan", ".home.arpa", ".invalid", ".test")
CVE_RE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,19}$")  # [0-9], not \d: \d matches Unicode digits
CWE_RE = re.compile(r"^CWE-[0-9]{1,6}$")
_NUMLABEL = re.compile(r"^(?:[0-9]+|0x[0-9a-f]*)$")  # decimal/hex label: IP-literal tricks
# IPv6 forms that embed an IPv4 address (NAT64, 6to4, IPv4-compatible, Teredo): refused outright
_V4_EMBEDDING = tuple(
    ipaddress.IPv6Network(n)
    for n in ("64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "::/96", "2001::/32")
)
# Ranges `ipaddress.is_global` may let through (6to4 relay anycast, site-local, discard, ORCHID v1,
# documentation): never an indicator and never a rule target.
NON_PUBLIC_EXTRA = tuple(
    ipaddress.ip_network(n)
    for n in ("192.88.99.0/24", "fec0::/10", "100::/64", "2001:2::/48", "2001:db8::/32")
)
# PROTECTED destinations: never accepted as an indicator, so a poisoned feed cannot make us block
# public resolvers, a whole shared suffix or the feeds we depend on. Owner additions come from
# the `protected_domains` setting. PROPOSED list.
PROTECTED_IPS = frozenset(
    {
        "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9",
        "2001:4860:4860::8888", "2001:4860:4860::8844", "2606:4700:4700::1111",
        "2606:4700:4700::1001", "2620:fe::fe",
    }
)  # fmt: skip
PROTECTED_SUFFIXES = frozenset(  # protected only when used as the WHOLE domain
    {
        "co.uk", "org.uk", "com.au", "github.io", "cloudfront.net",
        "herokuapp.com", "co.jp", "com.br", "co.in", "co.za", "gov.uk", "ac.uk", "me.uk",
        "com.cn", "com.mx", "com.tr", "com.sg", "co.nz", "blogspot.com", "azurewebsites.net",
        "appspot.com", "gov.au", "com.hk", "co.kr", "ne.jp",
    }
)  # fmt: skip
# Cloud/code-hosting APEX and named service hosts (exact match only): protected as domain
# indicators, and as URL indicators only with a root path. Tenant hosts under them
# (`<bucket>.s3.amazonaws.com`, `<org>.github.com`) stay ingestible so we keep detection there.
PROTECTED_HOSTS = frozenset(
    {
        "amazonaws.com", "s3.amazonaws.com", "api.aws", "github.com", "api.github.com",
        "raw.githubusercontent.com", "githubusercontent.com",
    }
)  # fmt: skip
_S3_REGION = re.compile(r"^s3[.-][a-z0-9-]+\.amazonaws\.com$")  # s3.<region>.amazonaws.com
# dns_block refuses EVERY host under these: DNS-blocking a whole cloud tenant host is too risky
# for v1 (see rules.validate); indicators for them are still ingested, only the rule is refused.
DNS_BLOCK_NEVER = frozenset({"amazonaws.com", "github.com", "githubusercontent.com", "api.aws"})
# Always protected, with subdomains, whatever `protected_domains` says (that setting only adds).
PROTECTED_BUILTIN = frozenset(
    {
        "google.com", "microsoft.com", "apple.com", "cloudflare.com", "pool.ntp.org",
        "windowsupdate.com", "googleapis.com", "gstatic.com", "windows.com", "office.com",
        "live.com",
    }
)  # fmt: skip
# the feed hosts (+ subdomains); a test pins this against FEEDS
FEED_HOSTS = frozenset(
    {"www.cisa.gov", "services.nvd.nist.gov", "urlhaus.abuse.ch", "api.abuseipdb.com"}
)


def norm_ip(v: str) -> str:
    s = v.strip()
    if "%" in s:  # scoped address (fe80::1%eth0): never a global indicator
        raise ValueError("scoped IP")
    ip = ipaddress.ip_address(s)  # ValueError on junk, CIDRs and hostnames
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        elif any(ip in n for n in _V4_EMBEDDING):
            raise ValueError("IPv6 embeds IPv4")
    # private, loopback, link-local, reserved, 0.0.0.0, multicast, extra ranges
    if not ip.is_global or ip.is_multicast or any(ip in n for n in NON_PUBLIC_EXTRA):
        raise ValueError("non-public IP")
    return str(ip)


def norm_domain(v: str) -> str:
    d = v.strip().lower().rstrip(".")
    labels = d.split(".")
    if len(d) > 253 or len(labels) < 2 or not all(_LABEL.fullmatch(x) for x in labels):
        raise ValueError("bad domain")
    if (
        _NUMLABEL.fullmatch(labels[-1])  # numeric/hex TLD
        or all(_NUMLABEL.fullmatch(x) for x in labels)  # 0x7f.0x1 and friends
        or d.endswith(_BAD_SUFFIX)
        or d == "localhost"
    ):
        raise ValueError("bad domain")
    return d


def _host(h: str) -> str:
    try:
        return norm_ip(h)
    except ValueError:
        return norm_domain(h)


def _under(host: str, names: frozenset[str]) -> bool:
    return any(host == n or host.endswith("." + n) for n in names)


def is_protected(kind: str, value: str, extra: frozenset[str] = frozenset()) -> bool:
    """True for a CANONICAL indicator that must never be ingested (see PROTECTED_*)."""
    if kind == "hash":
        return False
    u = urlsplit(value) if kind == "url" else None
    host = (u.hostname or "") if u else value
    if host in PROTECTED_IPS or host in PROTECTED_SUFFIXES:
        return True
    if host in PROTECTED_HOSTS or _S3_REGION.fullmatch(host):
        if u is None or u.path in ("", "/"):  # a URL with a real path is still ingested
            return True
    return _under(host, FEED_HOSTS) or _under(host, PROTECTED_BUILTIN) or _under(host, extra)


def norm_url(v: str) -> str:
    """Canonical form shared by ingest and /check: lowercase scheme+host, no trailing dot on the
    host, no fragment, default port dropped; path and query are kept exactly as given."""
    if len(v) > MAX_VALUE or any(c.isspace() for c in v):
        raise ValueError("bad url")
    u = urlsplit(v)
    if u.scheme.lower() not in ("http", "https") or u.username is not None or u.password:
        raise ValueError("bad url")
    host = u.hostname
    if not host or "@" in u.netloc:
        raise ValueError("bad url")
    port = u.port  # raises ValueError when out of range
    canon = _host(host.rstrip("."))
    netloc = f"[{canon}]" if ":" in canon else canon
    if port is not None and port != (80 if u.scheme == "http" else 443):
        netloc += f":{port}"
    return urlunsplit((u.scheme, netloc, u.path, u.query, ""))


def norm_hash(v: str) -> str:
    h = v.strip().lower()
    if len(h) not in (32, 40, 64) or not _HEX.fullmatch(h):
        raise ValueError("bad hash")
    return h


_NORM = {"ip": norm_ip, "domain": norm_domain, "url": norm_url, "hash": norm_hash}


def norm_indicator(kind: str, value: str) -> str:
    """The ONE canonical form (ingest, /check): sanitize (NFKC, invisibles), then normalize."""
    return _NORM[kind](clean(value))


class NormalizedThreat(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    indicator_type: IndicatorType
    indicator_value: Clean = Field(min_length=1, max_length=MAX_VALUE)
    category: Clean | None = Field(default=None, max_length=100)
    severity: Severity = "medium"
    first_seen: datetime | None = None
    expiry: datetime | None = None
    tags: tuple[Annotated[str, BeforeValidator(clean), Field(max_length=50)], ...] = ()
    source_url: Clean | None = Field(default=None, max_length=2048)

    @model_validator(mode="after")
    def _canonical(self) -> Self:
        object.__setattr__(
            self, "indicator_value", norm_indicator(self.indicator_type, self.indicator_value)
        )
        object.__setattr__(self, "tags", tuple(dict.fromkeys(t for t in self.tags if t))[:MAX_TAGS])
        return self


class NormalizedCve(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    source: Literal["cisa_kev", "nvd"]
    cve_id: Annotated[str, Field(pattern=CVE_RE.pattern)]
    title: Clean = Field(min_length=1, max_length=500)
    description: Clean = Field(min_length=1, max_length=8000)
    cvss_score: float | None = Field(default=None, ge=0, le=10, allow_inf_nan=False)
    severity: Severity | None = None
    affected_products: tuple[tuple[Clean, Clean], ...] = ()  # (vendor, product), capped
    cwe_ids: tuple[Annotated[str, Field(pattern=CWE_RE.pattern)], ...] = ()
    published_at: datetime
    modified_at: datetime | None = None
    exploited_in_wild: bool = False
    cisa_kev: bool = False
    rejected: bool = False  # NVD vulnStatus Rejected: kept but flagged, never shown as live

    @model_validator(mode="after")
    def _trim(self) -> Self:
        object.__setattr__(self, "affected_products", tuple(self.affected_products[:50]))
        object.__setattr__(self, "cwe_ids", tuple(dict.fromkeys(self.cwe_ids))[:20])
        return self


def trim(v: object, n: int) -> str:
    """Over-long free text is cut (not rejected): used for titles/descriptions before validation."""
    return clean(v)[:n] if isinstance(v, str) else ""


def parse_dt(v: object) -> datetime | None:
    """ISO-8601 or 'YYYY-MM-DD[ HH:MM:SS]' -> aware UTC; None when absent, invalid or outside the
    sane window MIN_DATE..now+1 day (a poisoned 9999-12-31 must not reach arithmetic or expiry)."""
    if not isinstance(v, str) or len(v) > 40:
        return None
    try:
        d = datetime.fromisoformat(v.strip().replace("Z", "+00:00"))
        d = d.replace(tzinfo=UTC) if d.tzinfo is None else d.astimezone(UTC)
    except (ValueError, OverflowError):
        return None
    return d if MIN_DATE <= d <= datetime.now(UTC) + timedelta(days=1) else None
