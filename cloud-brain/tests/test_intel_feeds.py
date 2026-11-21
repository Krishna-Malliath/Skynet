"""Adapters, normalization, confidence and the fetcher. Synthetic fixtures only; no real network."""

import json
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

import httpx
import pytest
from pydantic import SecretStr

from gateway.intel.confidence import (
    CORROBORATION_BONUS,
    FRESH_BONUS,
    SOURCE_WEIGHTS,
    calculate_confidence,
    confidence_from_sightings,
)
from gateway.intel.feeds import FEEDS, CisaKev, Feed, Nvd, Parsed, ParseResult, UrlHaus
from gateway.intel.fetch import FetchError, RateLimited, fetch, make_client
from gateway.intel.normalize import (
    CVE_RE,
    FEED_HOSTS,
    NormalizedCve,
    NormalizedThreat,
    is_protected,
    norm_domain,
    norm_hash,
    norm_ip,
    norm_url,
    parse_dt,
)
from gateway.settings import Settings
from gateway.textclean import clean

from conftest import TEST_MFA_KEY, TEST_SECRET, World

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)


def _cves(items: list[Parsed]) -> list[NormalizedCve]:
    assert all(isinstance(i, NormalizedCve) for i in items)
    return [i for i in items if isinstance(i, NormalizedCve)]


def _threats(items: list[Parsed]) -> list[NormalizedThreat]:
    assert all(isinstance(i, NormalizedThreat) for i in items)
    return [i for i in items if isinstance(i, NormalizedThreat)]


# ---------- CISA KEV ----------


def kev_doc() -> bytes:
    return json.dumps(
        {
            "vulnerabilities": [
                {
                    "cveID": "CVE-2024-0001", "vendorProject": "Acme", "product": "Widget",
                    "vulnerabilityName": "Acme Widget RCE", "dateAdded": "2024-03-01",
                    "shortDescription": "Remote code execution.",
                    "cwes": ["CWE-78", "NVD-CWE-noinfo", 5],
                },
                {  # over-long title is trimmed, control/bidi stripped
                    "cveID": "CVE-2024-0002", "vulnerabilityName": "T" * 900,
                    "shortDescription": "de\u202e\x00vil\u200b", "dateAdded": "2024-03-02",
                },
                {"cveID": "not-a-cve", "vulnerabilityName": "x", "shortDescription": "x",
                 "dateAdded": "2024-03-02"},
                {"cveID": "CVE-2024-0003", "vulnerabilityName": "no date", "shortDescription": "x"},
                {"cveID": "CVE-2024-0004", "vulnerabilityName": "", "shortDescription": "x",
                 "dateAdded": "2024-03-02"},
                "garbage",
                None,
            ]
        }
    ).encode()  # fmt: skip


def test_kev_parse_valid_and_hostile() -> None:
    items = _cves(CisaKev().parse(kev_doc()))
    assert [i.cve_id for i in items] == ["CVE-2024-0001", "CVE-2024-0002"]
    a, b = items
    assert a.cisa_kev and a.exploited_in_wild and a.source == "cisa_kev"
    assert a.cwe_ids == ("CWE-78",)
    assert a.affected_products == (("Acme", "Widget"),)
    assert a.published_at == datetime(2024, 3, 1, tzinfo=UTC)
    assert len(b.title) == 500
    assert b.description == "devil"


@pytest.mark.parametrize("body", [b"", b"not json", b"[1,2]", b"\xff\xfe", b"[" * 100000])
def test_kev_unusable_document_raises(body: bytes) -> None:
    with pytest.raises(ValueError):
        CisaKev().parse(body)


def test_kev_no_vulnerabilities_key_is_empty() -> None:
    assert CisaKev().parse(b"{}") == []


# ---------- NVD ----------


def _nvd_item(cid: str, **over: object) -> dict[str, object]:
    cve: dict[str, object] = {
        "id": cid,
        "published": "2026-05-30T10:00:00.000",
        "lastModified": "2026-05-31T10:00:00.000",
        "descriptions": [
            {"lang": "es", "value": "hola"},
            {"lang": "en", "value": "Heap overflow in Widget."},
        ],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "LOW"}}]},
        "weaknesses": [{"description": [{"lang": "en", "value": "CWE-787"}]}],
        "configurations": [
            {
                "nodes": [
                    {
                        "cpeMatch": [
                            {"vulnerable": True, "criteria": "cpe:2.3:a:acme:widget:1.0:*:*"},
                            {"vulnerable": False, "criteria": "cpe:2.3:o:other:os:1:*:*"},
                        ]
                    }
                ]
            }
        ],
    }
    cve.update(over)
    return {"cve": cve}


def nvd_doc(total: int = 1, start: int = 0, per: int = 200) -> bytes:
    return json.dumps(
        {
            "resultsPerPage": per, "startIndex": start, "totalResults": total,
            "vulnerabilities": [
                _nvd_item("CVE-2026-1111"),
                _nvd_item("CVE-2026-2222", metrics={"cvssMetricV31": [
                    {"cvssData": {"baseScore": 99999999999999999999}}]}),
                _nvd_item("CVE-2026-3333", metrics={"cvssMetricV31": [
                    {"cvssData": {"baseScore": float("inf")}}]}),
                _nvd_item("CVE-2026-4444", vulnStatus="Rejected"),
                _nvd_item("CVE-2026-5555", descriptions=[{"lang": "fr", "value": "x"}]),
                _nvd_item("CVE-2026-6666", published="yesterday"),
                _nvd_item("CVE-2026-7777", descriptions=[{"lang": "en", "value": "D" * 20000}]),
                _nvd_item("CVE-2026-8888", metrics="oops"),
                _nvd_item("bad-id"),
                {"cve": "nope"},
                7,
            ],
        }
    ).encode()  # fmt: skip


def test_nvd_parse_valid_and_hostile() -> None:
    items = {i.cve_id: i for i in _cves(Nvd().parse(nvd_doc()))}
    assert set(items) == {"CVE-2026-1111", "CVE-2026-4444", "CVE-2026-7777"}  # hostile dropped
    a = items["CVE-2026-1111"]
    assert a.cvss_score == 9.8 and a.severity == "critical"  # derived from the score, not the label
    assert a.description == "Heap overflow in Widget."
    assert a.cwe_ids == ("CWE-787",)
    assert a.affected_products == (("acme", "widget"),)
    assert a.source == "nvd" and not a.cisa_kev
    assert len(items["CVE-2026-7777"].description) == 8000  # trimmed, not rejected


def test_nvd_rejected_is_kept_but_flagged() -> None:
    items = {i.cve_id: i for i in _cves(Nvd().parse(nvd_doc()))}
    assert items["CVE-2026-4444"].rejected and not items["CVE-2026-1111"].rejected


def test_nvd_has_more() -> None:
    f = Nvd()
    assert f.has_more(nvd_doc(total=450, start=0))
    assert f.has_more(nvd_doc(total=450, start=200))
    assert not f.has_more(nvd_doc(total=450, start=400))
    assert not f.has_more(json.dumps({"startIndex": "0", "resultsPerPage": 5}).encode())


def test_nvd_params_are_fixed_and_paged() -> None:
    p = Nvd().params(2, NOW)
    assert p["startIndex"] == "400" and p["resultsPerPage"] == "200"
    assert p["lastModEndDate"] == "2026-06-01T12:00:00.000"
    assert p["lastModStartDate"] == "2026-05-29T12:00:00.000"


def test_nvd_key_only_in_header(world: World) -> None:
    f = Nvd()
    assert f.headers(world.settings) == {}
    s = world.settings.model_copy(update={"nvd_api_key": SecretStr("synthetic-nvd-key")})
    assert f.headers(s) == {"apiKey": "synthetic-nvd-key"}
    assert "synthetic-nvd-key" not in repr(s) and "synthetic-nvd-key" not in str(f.params(0, NOW))


def test_blank_nvd_key_env_is_none() -> None:
    s = Settings.model_validate(
        {
            "jwt_secret": TEST_SECRET, "database_url": "sqlite://", "nvd_api_key": "  ",
            "redis_url": "redis://:pw@localhost:6379/0", "mfa_encryption_key": TEST_MFA_KEY,
        }
    )  # fmt: skip
    assert s.nvd_api_key is None


# ---------- URLhaus ----------


def urlhaus_csv(added: str = "2024-03-01 10:00:00") -> bytes:
    def row(i: int, url: str, tags: str = "elf,Mozi", link: str | None = None) -> str:
        link = link if link is not None else f"https://urlhaus.abuse.ch/url/{i}/"
        return (
            f'"{i}","{added}","{url}","online","{added}","malware_download","{tags}","{link}","r"'
        )

    rows = [
        "################",
        "# abuse.ch URLhaus recent URLs",
        '# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter',
        "################",
        row(1, "http://malware-host.example.net/a.exe"),
        row(
            2, "http://5.6.7.8:8080/b.sh", tags="a\u202eb,c\x01d," + "t" * 80,
            link="https://evil.example.org/x",
        ),
        row(3, "http://127.0.0.1/x"),
        row(4, "http://localhost/x"),
        row(5, "http://10.0.0.5/x"),
        row(6, "http://user:pw@evil-host.example.net/x"),
        row(7, "ftp://evil-host.example.net/x"),
        row(8, "http://" + "a" * 3000 + ".example.net/"),
        row(9, "http://[::1]/x"),
        row(10, "http://2130706433/x"),
        row(11, "http://malware-host.example.net/a.exe"),  # duplicate value
        '"12","short"',
        "",
        "\x00\x00",
    ]
    return "\n".join(rows).encode()


def test_urlhaus_parse_valid_and_hostile() -> None:
    items = _threats(UrlHaus().parse(urlhaus_csv()))
    assert [i.indicator_value for i in items] == [
        "http://malware-host.example.net/a.exe",
        "http://5.6.7.8:8080/b.sh",
        "http://malware-host.example.net/a.exe",  # dedupe happens at ingest
    ]
    a, b, _ = items
    assert a.indicator_type == "url" and a.severity == "high" and a.category == "malware_download"
    assert a.tags == ("elf", "Mozi")
    assert a.source_url == "https://urlhaus.abuse.ch/url/1/"
    assert a.first_seen == datetime(2024, 3, 1, 10, tzinfo=UTC)
    assert a.expiry == datetime(2024, 3, 31, 10, tzinfo=UTC)
    assert b.source_url is None  # link outside abuse.ch is dropped
    assert b.tags[0] == "ab" and b.tags[1] == "cd" and len(b.tags[2]) == 50


def test_urlhaus_garbage_and_oversized_field() -> None:
    assert UrlHaus().parse(b"") == []
    assert UrlHaus().parse(b"\xff\xfe\x00 not,csv") == []
    big = b'"1","2024-03-01","http://a.example.net/' + b"x" * 200_000 + b'"'
    assert UrlHaus().parse(big) == []  # csv field limit -> stop, no crash


# ---------- normalization ----------


@pytest.mark.parametrize(
    "v", ["127.0.0.1", "10.1.2.3", "192.168.0.1", "172.16.5.5", "169.254.169.254",
          "0.0.0.0",  # noqa: S104 - synthetic "unspecified address" value that must be rejected
          "::1", "::", "fe80::1", "fc00::1", "224.0.0.1", "255.255.255.255", "100.64.0.1",
          "198.51.100.7", "::ffff:127.0.0.1", "1.2.3.0/24", "1.2.3", "evil.example.net", "",
          "1.2.3.4.5",
          "64:ff9b::808:808", "64:ff9b:1::808:808", "2002:808:808::1", "::808:808",
          "::8.8.8.8", "2001:0:4136:e378:8000:63bf:f7f7:f7f7",  # IPv6 embedding a public IPv4
          "fe80::1%eth0", "2606:4700:4700::1111%eth0", "5.6.7.8%1"]  # scoped
)  # fmt: skip
def test_norm_ip_rejects(v: str) -> None:
    with pytest.raises(ValueError):
        norm_ip(v)


def test_norm_ip_accepts_public() -> None:
    assert norm_ip(" 5.6.7.8 ") == "5.6.7.8"
    assert norm_ip("::ffff:5.6.7.8") == "5.6.7.8"
    assert norm_ip("2606:4700:4700:0:0:0:0:1111") == "2606:4700:4700::1111"


@pytest.mark.parametrize(
    "v", ["localhost", "a", "1.2.3.4", "foo.localhost", "x.local", "a b.example.net", "-a.net",
          "a-.net", "a..net", "ex\nample.net", "ünï.example.net", "a" * 64 + ".net", "x.123",
          ("a" * 60 + ".") * 5 + "net", "", "foo.internal", "0x7f.0x1", "0x7f.0x1.0x0.0x1",
          "a.0x1", "a.0x", "1.2.3.0x4", "012.34"]
)  # fmt: skip
def test_norm_domain_rejects(v: str) -> None:
    with pytest.raises(ValueError):
        norm_domain(v)


def test_norm_domain_accepts() -> None:
    assert norm_domain(" Evil-Host.Example.NET. ") == "evil-host.example.net"
    assert norm_domain("xn--80ak6aa92e.com") == "xn--80ak6aa92e.com"


@pytest.mark.parametrize(
    "v", ["ftp://a.example.net/", "http://127.0.0.1/", "http://localhost/", "http://10.0.0.1/a",
          "http://u:p@a.example.net/", "http://u@a.example.net/", "http:///x",
          "javascript:alert(1)",
          "http://a.example.net:99999/", "http://a b.example.net/", "//a.example.net/",
          "http://[::1]/", "http://metadata/", "http://169.254.169.254/latest",
          "http://" + "a" * 2050]
)  # fmt: skip
def test_norm_url_rejects(v: str) -> None:
    with pytest.raises(ValueError):
        norm_url(v)


def test_norm_url_accepts() -> None:
    assert norm_url("https://a.example.net:8443/p?q=1#f") == "https://a.example.net:8443/p?q=1"
    assert norm_url("http://5.6.7.8/x") == "http://5.6.7.8/x"


def test_norm_url_canonical_form() -> None:
    want = "http://evil.example.net/Path/A?Q=1&b=%41"  # path and query are kept exactly
    assert norm_url("HTTP://EVIL.Example.NET./Path/A?Q=1&b=%41#frag") == want
    assert norm_url("http://evil.example.net:80/Path/A?Q=1&b=%41") == want
    assert norm_url("HTTPS://Evil.Example.net.:443/") == "https://evil.example.net/"
    assert norm_url("https://evil.example.net:80/") == "https://evil.example.net:80/"  # non-default
    v6 = "http://[2606:4700:4700::1111]:8080/x"
    assert norm_url(v6) == v6
    assert norm_url("http://EVIL.example.net") == "http://evil.example.net"
    for u in (want, "https://evil.example.net:8443/a", "http://[2606:4700:4700::1111]/x"):
        assert norm_url(norm_url(u)) == norm_url(u)


def test_norm_hash() -> None:
    assert norm_hash("A" * 32) == "a" * 32
    assert norm_hash("0" * 64) == "0" * 64
    for bad in ("g" * 32, "a" * 31, "a" * 33, "", "a" * 64 + "\n" + "b"):
        with pytest.raises(ValueError):
            norm_hash(bad)


def test_threat_model_strict() -> None:
    with pytest.raises(ValueError):
        NormalizedThreat(indicator_type="ip", indicator_value="127.0.0.1")
    with pytest.raises(ValueError):
        NormalizedThreat(indicator_type="ip", indicator_value="5.6.7.8", category="c" * 101)
    with pytest.raises(ValueError):
        NormalizedThreat.model_validate(
            {"indicator_type": "ip", "indicator_value": "5.6.7.8", "severity": "urgent"}
        )
    t = NormalizedThreat(
        indicator_type="domain", indicator_value="Evil.Example.NET", tags=("a", "a", "")
    )
    assert t.indicator_value == "evil.example.net" and t.tags == ("a",)
    t2 = NormalizedThreat(
        indicator_type="ip", indicator_value="5.6.7.8", category="mal\u202ewa\x00re"
    )
    assert t2.category == "malware"


# ---------- confidence (PROPOSED weights; table test) ----------

H = timedelta(hours=1)


@pytest.mark.parametrize(
    ("sources", "age", "expected"),
    [
        (["cisa_kev"], 2 * H, 1.0),  # .95 + .10 clamped
        (["cisa_kev"], timedelta(days=5), 0.95),
        (["nvd"], timedelta(days=5), 0.9),
        (["urlhaus"], 2 * H, 0.7),
        (["urlhaus"], timedelta(days=5), 0.6),
        (["urlhaus"], timedelta(days=31), 0.4),
        (["unknown_feed"], timedelta(days=5), 0.4),
        (["unknown_feed"], timedelta(days=31), 0.2),
        (["urlhaus", "other"], timedelta(days=5), 0.75),  # corroboration +.15
        (["urlhaus", "other"], 2 * H, 0.85),
        (["urlhaus", "urlhaus"], timedelta(days=5), 0.6),  # same source twice is not corroboration
        (["urlhaus"], 24 * H, 0.6),  # exactly 24 h is no longer fresh
        (["urlhaus"], timedelta(days=30), 0.6),  # exactly 30 d is not yet stale
        ([], 2 * H, 0.1),
    ],
)
def test_confidence_table(sources: list[str], age: timedelta, expected: float) -> None:
    assert calculate_confidence(sources, NOW - age, NOW) == pytest.approx(expected)


# ---------- fetcher ----------


def _settings(w: World, **over: object) -> Settings:
    return w.settings.model_copy(update=over)


def _fetch(
    w: World, handler: httpx.MockTransport, feed: Feed | None = None, **over: object
) -> bytes:
    s = _settings(w, **over)
    with make_client(s, transport=handler) as c:
        return fetch(c, feed or CisaKev(), s, 0, NOW)


def test_fetch_ok_sends_only_https_to_the_constant_host(world: World) -> None:
    seen: list[httpx.Request] = []

    def h(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(200, content=b"{}")

    assert _fetch(world, httpx.MockTransport(h)) == b"{}"
    assert len(seen) == 1 and seen[0].url.scheme == "https"
    assert seen[0].url.host == "www.cisa.gov"


def test_fetch_response_size_cap_declared(world: World) -> None:
    t = httpx.MockTransport(lambda r: httpx.Response(200, content=b"x" * 2048))
    with pytest.raises(FetchError, match="response too large"):
        _fetch(world, t, intel_max_response_bytes=1024)


def test_fetch_response_size_cap_enforced_while_streaming(world: World) -> None:
    sent: list[int] = []

    def chunks() -> Iterator[bytes]:
        for _ in range(1000):  # unbounded in practice; the cap must stop us early
            sent.append(1)
            yield b"x" * 512

    t = httpx.MockTransport(lambda r: httpx.Response(200, content=chunks()))
    with pytest.raises(FetchError, match="response too large"):
        _fetch(world, t, intel_max_response_bytes=1024)
    assert len(sent) < 10


def test_fetch_refuses_redirect_to_other_host(world: World) -> None:
    calls: list[str] = []

    def h(req: httpx.Request) -> httpx.Response:
        calls.append(req.url.host)
        return httpx.Response(302, headers={"Location": "https://evil.example.org/x"})

    with pytest.raises(FetchError, match="redirect refused"):
        _fetch(world, httpx.MockTransport(h))
    assert calls == ["www.cisa.gov"]  # the redirect target was never contacted


def test_fetch_refuses_non_https_feed(world: World) -> None:
    class Bad(Feed):
        name, source_type, url = "bad", "x", "http://www.cisa.gov/f.json"

        def parse(self, body: bytes) -> list[Parsed]:
            return []

    called: list[int] = []

    def h(req: httpx.Request) -> httpx.Response:
        called.append(1)
        return httpx.Response(200, content=b"{}")

    with pytest.raises(FetchError, match="not https"):
        _fetch(world, httpx.MockTransport(h), Bad())
    assert called == []


def test_fetch_errors_are_fixed_labels(world: World) -> None:
    def boom(req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connect failed for https://x/?apiKey=SECRET", request=req)

    with pytest.raises(FetchError) as e1:
        _fetch(world, httpx.MockTransport(boom))
    assert "SECRET" not in str(e1.value) and "ConnectError" in str(e1.value)

    def slow(req: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("t", request=req)

    with pytest.raises(FetchError, match="^timeout$"):
        _fetch(world, httpx.MockTransport(slow))
    with pytest.raises(FetchError, match="^HTTP 500$"):
        _fetch(world, httpx.MockTransport(lambda r: httpx.Response(500, content=b"SECRET")))


def test_client_does_not_follow_redirects_or_use_env_proxies(world: World) -> None:
    c = make_client(world.settings)
    try:
        assert c.follow_redirects is False
        assert c.timeout.read == float(world.settings.intel_http_timeout_seconds)
    finally:
        c.close()


def test_registry_urls_are_hardcoded_https() -> None:
    assert set(FEEDS) == {"cisa_kev", "nvd", "urlhaus", "abuseipdb"}
    assert all(f.url.startswith("https://") for f in FEEDS.values())


# ---------- poisoned records, dates, partial parses ----------


def test_nvd_overflowing_score_skips_only_that_record() -> None:
    doc = json.loads(nvd_doc())
    doc["vulnerabilities"] = [
        _nvd_item("CVE-2026-1111"),
        _nvd_item("CVE-2026-2222", metrics={"cvssMetricV31": [
            {"cvssData": {"baseScore": 10**400}}]}),  # float() raises OverflowError
        _nvd_item("CVE-2026-3333"),
    ]
    res = Nvd().parse(json.dumps(doc).encode())
    assert isinstance(res, ParseResult)
    assert [i.cve_id for i in _cves(res)] == ["CVE-2026-1111", "CVE-2026-3333"]
    assert res.skipped == 1 and not res.partial


def test_urlhaus_poisoned_dates_never_kill_the_feed_and_always_expire() -> None:
    def row(i: int, added: str) -> str:
        return f'"{i}","{added}","http://h{i}.example.net/x","online","","mw","t","",""'

    body = "\n".join(
        [row(1, "9999-12-31 00:00:00"), row(2, "not a date"), row(3, ""), row(4, "1999-01-01"),
         row(5, "2024-03-01 10:00:00")]
    ).encode()
    before = datetime.now(UTC)
    res = UrlHaus().parse(body)
    assert isinstance(res, ParseResult)
    items = _threats(res)
    assert len(items) == 5 and res.skipped == 0
    for it in items[:4]:  # unparseable or out-of-window date: expiry = now + TTL, never NULL
        assert it.first_seen is None and it.expiry is not None
        assert before + timedelta(days=30) <= it.expiry <= datetime.now(UTC) + timedelta(days=30)
    assert items[4].expiry == datetime(2024, 3, 31, 10, tzinfo=UTC)


def test_parse_dt_window() -> None:
    assert parse_dt("2024-03-01") == datetime(2024, 3, 1, tzinfo=UTC)
    assert parse_dt("9999-12-31") is None and parse_dt("1999-12-31") is None
    assert parse_dt((datetime.now(UTC) + timedelta(days=3)).isoformat()) is None


def test_urlhaus_csv_error_marks_parse_partial() -> None:
    good = urlhaus_csv().decode().splitlines()[4]
    big = '"1","2024-03-01","http://a.example.net/' + "x" * 200_000 + '"'
    res = UrlHaus().parse("\n".join([good, big, good]).encode())
    assert [i.indicator_value for i in _threats(res)] == ["http://malware-host.example.net/a.exe"]
    assert isinstance(res, ParseResult) and res.partial and res.skipped == 1


# ---------- ASCII-only IDs, sanitizer ----------


def test_cve_cwe_ids_are_ascii_digits_only() -> None:
    fullwidth = "２０２４-０００１"
    assert CVE_RE.fullmatch("CVE-2024-0001")
    assert not CVE_RE.fullmatch("CVE-" + fullwidth)
    doc = json.dumps({"vulnerabilities": [
        {"cveID": "CVE-" + fullwidth, "vulnerabilityName": "x", "shortDescription": "x",
         "dateAdded": "2024-03-02", "cwes": ["CWE-７８"]},
        {"cveID": "CVE-2024-0002", "vulnerabilityName": "x", "shortDescription": "x",
         "dateAdded": "2024-03-02", "cwes": ["CWE-７８", "CWE-79"]},
    ]}).encode()  # fmt: skip
    items = _cves(CisaKev().parse(doc))
    assert [i.cve_id for i in items] == ["CVE-2024-0002"] and items[0].cwe_ids == ("CWE-79",)


def test_clean_strips_invisible_text_and_normalizes() -> None:
    hidden = "a\U000e0041⁠⁤­️​‮b\x00"
    assert clean(hidden) == "ab"
    assert clean("ｅｖｉｌ") == "evil"  # NFKC: fullwidth -> ASCII
    assert clean(5) == 5


# ---------- protected destinations ----------


def test_protected_destinations() -> None:
    extra = frozenset({"owner.example.net", "9.9.9.10"})
    for kind, v in [
        ("ip", "8.8.8.8"), ("ip", "1.0.0.1"), ("ip", "9.9.9.10"), ("domain", "co.uk"),
        ("domain", "github.io"), ("domain", "amazonaws.com"), ("domain", "urlhaus.abuse.ch"),
        ("domain", "x.services.nvd.nist.gov"), ("domain", "owner.example.net"),
        ("domain", "a.owner.example.net"), ("url", "http://8.8.8.8/x"),
        ("url", "https://github.io/x"), ("url", "http://www.cisa.gov/a"),
        ("url", "http://owner.example.net/a"), ("domain", "s3.amazonaws.com"),
        ("domain", "s3.us-east-1.amazonaws.com"), ("domain", "github.com"),
        ("domain", "api.github.com"), ("domain", "raw.githubusercontent.com"),
        ("domain", "githubusercontent.com"), ("url", "https://github.com/"),
        ("domain", "time.windows.com"), ("domain", "x.googleapis.com"), ("domain", "blogspot.com"),
        ("domain", "ne.jp"), ("domain", "appspot.com"), ("domain", "api.aws"),
    ]:  # fmt: skip
        assert is_protected(kind, v, extra), (kind, v)
    for kind, v in [
        ("ip", "5.6.7.8"), ("domain", "evil.github.io"), ("domain", "evil.co.uk"),
        ("domain", "notowner.example.net"), ("url", "http://evil.github.io/x"),
        ("hash", "a" * 64), ("domain", "evilgoogle.com"), ("domain", "google.com.evil.tld"),
        ("domain", "mybucket.s3.amazonaws.com"), ("domain", "evil.blogspot.com"),
        ("url", "https://mybucket.s3.amazonaws.com/path/x"),
        ("url", "https://github.com/evil/repo"), ("url", "https://raw.githubusercontent.com/a/b"),
        ("url", "https://evilgoogle.com/"),
    ]:  # fmt: skip
        assert not is_protected(kind, v, extra), (kind, v)
    hosts = {urlsplit(f.url).hostname for f in FEEDS.values()}
    assert hosts <= FEED_HOSTS  # the feeds we depend on can never be indicators


def test_protected_domains_setting_parses_comma_list() -> None:
    s = Settings.model_validate(
        {
            "jwt_secret": TEST_SECRET, "database_url": "sqlite://",
            "redis_url": "redis://:pw@localhost:6379/0", "mfa_encryption_key": TEST_MFA_KEY,
            "protected_domains": " Owner.Example.NET., 5.6.7.8 ,,",
        }
    )  # fmt: skip
    assert s.protected_domains == ["owner.example.net", "5.6.7.8"]
    assert s.intel_fetch_deadline_seconds == 60


def test_single_urlhaus_indicator_can_never_reach_block_threshold() -> None:
    best = SOURCE_WEIGHTS["urlhaus"] + FRESH_BONUS  # max recency bonus, single source
    assert best < 0.8
    assert calculate_confidence(["urlhaus"], NOW, NOW) == pytest.approx(best)
    assert calculate_confidence(["urlhaus", "urlhaus"], NOW, NOW) < 0.8
    assert best + CORROBORATION_BONUS >= 0.8  # only a second, distinct source can get there


def test_confidence_from_real_sightings() -> None:
    d = timedelta(days=1)
    assert confidence_from_sightings({"urlhaus": NOW}, NOW) == pytest.approx(0.7)
    assert confidence_from_sightings({"urlhaus": NOW - 40 * d}, NOW) == pytest.approx(0.4)  # stale
    assert confidence_from_sightings({"urlhaus": NOW - 5 * d}, NOW) == pytest.approx(0.6)
    fresh2 = {"urlhaus": NOW, "other": NOW - 2 * d}
    assert confidence_from_sightings(fresh2, NOW) == pytest.approx(0.85)
    old2 = {"urlhaus": NOW, "other": NOW - 40 * d}  # an old sighting no longer corroborates
    assert confidence_from_sightings(old2, NOW) == pytest.approx(0.7)


# ---------- fetcher: 429, deadline, NVD pacing ----------


def test_fetch_429_is_rate_limited_with_capped_retry_after(world: World) -> None:
    def h(retry: str | None) -> httpx.MockTransport:
        hdr = {} if retry is None else {"Retry-After": retry}
        return httpx.MockTransport(lambda r: httpx.Response(429, headers=hdr, content=b"SECRET"))

    for retry, wait in [("3", 3.0), ("99999", 30.0), ("soon", 30.0), (None, 30.0)]:
        with pytest.raises(RateLimited, match="^rate_limited$") as e:
            _fetch(world, h(retry))
        assert e.value.retry_after == wait and "SECRET" not in str(e.value)


def test_fetch_total_deadline(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    ticks = iter(range(0, 10_000, 100))  # every clock read is 100 s later
    monkeypatch.setattr("gateway.intel.fetch._clock", lambda: float(next(ticks)))
    t = httpx.MockTransport(lambda r: httpx.Response(200, content=b"{}"))
    with pytest.raises(FetchError, match="^deadline exceeded$"):
        _fetch(world, t, intel_fetch_deadline_seconds=60)


def test_nvd_page_delay_only_without_api_key(world: World) -> None:
    assert Nvd().page_delay(world.settings) == 6.5
    keyed = world.settings.model_copy(update={"nvd_api_key": SecretStr("synthetic-nvd-key")})
    assert Nvd().page_delay(keyed) == 0.0 and UrlHaus().page_delay(world.settings) == 0.0
