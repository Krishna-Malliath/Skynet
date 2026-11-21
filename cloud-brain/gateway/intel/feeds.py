"""Feed adapters. URLs are HARD-CODED https constants: not configurable by users, settings or feed
content, and nothing found inside a feed is ever fetched. parse() never raises for a bad
RECORD (it is skipped); it raises ValueError only when the whole document is unusable.
"""

import csv
import itertools
import json
from abc import ABC, abstractmethod
from collections.abc import Callable, Iterable
from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import ValidationError

from gateway.intel.normalize import (
    CWE_RE,
    NormalizedCve,
    NormalizedThreat,
    Severity,
    parse_dt,
    trim,
)
from gateway.intel.schedule import MISSING_KEY
from gateway.settings import Settings
from gateway.textclean import clean

Parsed = NormalizedThreat | NormalizedCve
URLHAUS_TTL = timedelta(days=30)  # PROPOSED: how long a URLhaus sighting stays active
ABUSEIPDB_TTL = timedelta(days=7)  # PROPOSED: last report + 7 days
NVD_KEYLESS_DELAY = 6.5  # seconds between pages without an API key (public limit: 5 req / 30 s)


class ParseResult(list[Parsed]):
    """Parsed records plus bookkeeping: `skipped` = records dropped, `partial` = parse aborted."""

    skipped: int = 0
    partial: bool = False


class Feed(ABC):
    name: str  # also the indicator_sources.source value and the confidence weight key
    source_type: str
    url: str  # HARD-CODED https constant (SSRF); the fetcher re-checks scheme and host
    max_pages: int = 1  # hard cap on requests per run

    def params(self, page: int, now: datetime) -> dict[str, str]:
        return {}

    def headers(self, settings: Settings) -> dict[str, str]:
        return {}

    @abstractmethod
    def parse(self, body: bytes) -> list[Parsed]: ...

    def disabled_reason(self, settings: Settings) -> str | None:
        """A fixed label when the feed cannot run (e.g. its key is missing), else None."""
        return None

    def has_more(self, body: bytes) -> bool:
        return False

    def page_delay(self, settings: Settings) -> float:
        return 0.0


_BAD_RECORD = (ValidationError, ValueError, TypeError, KeyError, AttributeError, ArithmeticError)


def _each(rows: Iterable[Any], build: Callable[[dict[str, Any]], Parsed]) -> ParseResult:
    out = ParseResult()
    for row in rows:
        if not isinstance(row, dict):
            out.skipped += 1
            continue
        try:
            out.append(build(row))
        except _BAD_RECORD:
            out.skipped += 1  # hostile/malformed record: drop only it, keep the rest
    return out


def _json(body: bytes) -> dict[str, Any]:
    try:
        doc = json.loads(body)
    except (ValueError, RecursionError):  # JSONDecodeError and UnicodeDecodeError are ValueErrors
        raise ValueError("invalid JSON") from None
    if not isinstance(doc, dict):
        raise ValueError("unexpected JSON shape")
    return doc


def _list(v: Any) -> list[Any]:
    return v if isinstance(v, list) else []


class CisaKev(Feed):
    name = "cisa_kev"
    source_type = "gov_alert"
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

    def parse(self, body: bytes) -> list[Parsed]:
        def build(r: dict[str, Any]) -> Parsed:
            vendor = trim(r.get("vendorProject"), 100)
            cwes = [c for c in _list(r.get("cwes")) if isinstance(c, str) and CWE_RE.fullmatch(c)]
            return NormalizedCve(
                source="cisa_kev",
                cve_id=r["cveID"],
                title=trim(r.get("vulnerabilityName"), 500),
                description=trim(r.get("shortDescription"), 8000),
                affected_products=((vendor, trim(r.get("product"), 100)),),
                cwe_ids=tuple(cwes[:20]),
                published_at=_required(parse_dt(r.get("dateAdded"))),
                cisa_kev=True,
                exploited_in_wild=True,
            )

        return _each(_list(_json(body).get("vulnerabilities")), build)


def _required(d: datetime | None) -> datetime:
    if d is None:
        raise ValueError("missing or invalid date")
    return d


def _severity(score: float | None) -> Severity | None:
    if score is None or not 0 < score <= 10:
        return None
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"


def _num(v: Any) -> float | None:
    return float(v) if isinstance(v, int | float) and not isinstance(v, bool) else None


class Nvd(Feed):
    name = "nvd"
    source_type = "cve"
    url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    max_pages = 10  # x PAGE = 2000 CVEs per run
    PAGE = 200
    WINDOW = timedelta(days=3)  # shortcut: modified-in-last-3-days only; no first-run backfill

    def params(self, page: int, now: datetime) -> dict[str, str]:
        fmt = "%Y-%m-%dT%H:%M:%S.000"
        return {
            "resultsPerPage": str(self.PAGE),
            "startIndex": str(page * self.PAGE),
            "lastModStartDate": (now - self.WINDOW).astimezone(UTC).strftime(fmt),
            "lastModEndDate": now.astimezone(UTC).strftime(fmt),
        }

    def headers(self, settings: Settings) -> dict[str, str]:
        key = settings.nvd_api_key  # header only: never in the URL, logs, errors or the DB
        return {"apiKey": key.get_secret_value()} if key else {}

    def page_delay(self, settings: Settings) -> float:
        return 0.0 if settings.nvd_api_key else NVD_KEYLESS_DELAY

    def has_more(self, body: bytes) -> bool:
        d = _json(body)
        start, per, total = d.get("startIndex"), d.get("resultsPerPage"), d.get("totalResults")
        if not (isinstance(start, int) and isinstance(per, int) and isinstance(total, int)):
            return False
        return per > 0 and start + per < total

    def parse(self, body: bytes) -> list[Parsed]:
        def build(item: dict[str, Any]) -> Parsed:
            c = item["cve"]
            desc = next(
                (d.get("value") for d in _list(c.get("descriptions")) if d.get("lang") == "en"),
                None,
            )
            score = None
            for k in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
                m = _list(c.get("metrics", {}).get(k))
                if m:
                    score = _num(m[0]["cvssData"]["baseScore"])
                    break
            cwes = (
                d["value"]
                for w in _list(c.get("weaknesses"))
                for d in _list(w.get("description"))
                if isinstance(d.get("value"), str)
            )
            cpes = (
                m["criteria"].split(":")
                for n in _list(c.get("configurations"))
                for node in _list(n.get("nodes"))
                for m in _list(node.get("cpeMatch"))
                if m.get("vulnerable") and isinstance(m.get("criteria"), str)
            )
            products = dict.fromkeys(
                (trim(p[3], 100), trim(p[4], 100))
                for p in itertools.islice(cpes, 500)
                if len(p) > 4
            )
            text = trim(desc, 8000)
            return NormalizedCve(
                source="nvd",
                cve_id=c["id"],
                title=text[:200],
                description=text,
                cvss_score=score,
                severity=_severity(score),
                affected_products=tuple(itertools.islice(products, 50)),
                cwe_ids=tuple(w for w in itertools.islice(cwes, 40) if CWE_RE.fullmatch(w)),
                published_at=_required(parse_dt(c.get("published"))),
                modified_at=parse_dt(c.get("lastModified")),
                rejected=c.get("vulnStatus") == "Rejected",
            )

        return _each(_list(_json(body).get("vulnerabilities")), build)


class UrlHaus(Feed):
    """abuse.ch URLhaus recent-URLs CSV: id,dateadded,url,url_status,last_online,threat,tags,..."""

    name = "urlhaus"
    source_type = "blocklist"
    url = "https://urlhaus.abuse.ch/downloads/csv_recent/"
    LINK = "https://urlhaus.abuse.ch/"  # the only prefix kept as source_url (stored, never fetched)

    def parse(self, body: bytes) -> list[Parsed]:
        text = body.decode("utf-8", errors="replace").replace("\x00", "")
        lines = (ln for ln in text.splitlines() if ln.strip() and not ln.startswith("#"))
        out = ParseResult()
        now = datetime.now(UTC)
        try:
            for row in csv.reader(lines):
                if len(row) < 7:
                    out.skipped += 1
                    continue
                try:
                    first = parse_dt(row[1])
                    link = clean(row[7]) if len(row) > 7 else ""
                    out.append(
                        NormalizedThreat(
                            indicator_type="url",
                            indicator_value=row[2],
                            category=trim(row[5], 100) or None,
                            severity="high",
                            first_seen=first,
                            # never NULL (= never expires): unparseable date -> now + TTL
                            expiry=(first or now) + URLHAUS_TTL,
                            tags=tuple(trim(t, 50) for t in row[6].split(",")[:40]),
                            source_url=link if link.startswith(self.LINK) else None,
                        )
                    )
                except _BAD_RECORD:
                    out.skipped += 1
        except csv.Error:  # oversized/garbled field: keep what was parsed, flag the run partial
            out.skipped += 1
            out.partial = True
        return out


class AbuseIpDb(Feed):
    """AbuseIPDB blacklist (keyed): {"data": [{ipAddress, abuseConfidenceScore, lastReportedAt}]}.
    The key goes ONLY in the `Key` header. countryCode is ignored (no column for it)."""

    name = "abuseipdb"
    source_type = "blocklist"
    url = "https://api.abuseipdb.com/api/v2/blacklist"
    LIMIT = 10_000  # records requested (the free-plan maximum)
    MIN_SCORE = 90  # confidenceMinimum sent, and the floor enforced on the response

    def params(self, page: int, now: datetime) -> dict[str, str]:
        return {"confidenceMinimum": str(self.MIN_SCORE), "limit": str(self.LIMIT)}

    def headers(self, settings: Settings) -> dict[str, str]:
        key = settings.abuseipdb_api_key
        return {"Key": key.get_secret_value(), "Accept": "application/json"} if key else {}

    def disabled_reason(self, settings: Settings) -> str | None:
        return None if settings.abuseipdb_api_key else MISSING_KEY

    def parse(self, body: bytes) -> list[Parsed]:
        now = datetime.now(UTC)

        def build(r: dict[str, Any]) -> Parsed:
            ip, score = r.get("ipAddress"), r.get("abuseConfidenceScore")
            if not isinstance(ip, str) or isinstance(score, bool) or not isinstance(score, int):
                raise ValueError("bad record")
            if not 0 <= score <= 100:
                raise ValueError("bad score")
            if score < self.MIN_SCORE:  # defense in depth: never trust the server
                raise ValueError("below minimum score")
            last = parse_dt(r.get("lastReportedAt"))
            return NormalizedThreat(
                indicator_type="ip",
                indicator_value=ip,
                category="abusive_ip",
                severity="high" if score >= 95 else "medium",
                first_seen=last,
                expiry=(last or now) + ABUSEIPDB_TTL,  # never NULL (= never expires)
                tags=("abuseipdb",),
            )

        return _each(_list(_json(body).get("data")), build)


FEEDS: dict[str, Feed] = {f.name: f for f in (CisaKev(), Nvd(), UrlHaus(), AbuseIpDb())}
