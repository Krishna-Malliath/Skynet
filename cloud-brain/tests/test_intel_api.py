"""Read-only /intel API: auth, roles, filters, keyset pagination, /check, global data."""

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from gateway.models import Cve, IndicatorSource, IntelSource, ThreatIndicator

from conftest import World, bearer, login

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)


def _ind(
    kind: str, value: str, *, conf: float = 0.5, sev: str = "medium", seen: datetime = NOW,
    cat: str | None = "malware", active: bool = True, sources: tuple[str, ...] = ("urlhaus",),
    id_: uuid.UUID | None = None,
) -> list[Any]:  # fmt: skip
    i = ThreatIndicator(
        id=id_ or uuid.uuid4(), indicator_type=kind, indicator_value=value, category=cat,
        severity=sev, confidence=conf, first_seen=seen, last_seen=seen, tags=["t"],
        is_active=active,
    )  # fmt: skip
    return [i] + [
        IndicatorSource(indicator_id=i.id, source=s, first_seen=seen, last_seen=seen)
        for s in sources
    ]


def _seed(w: World, objs: list[Any]) -> None:
    with w.db() as db:
        db.add_all(o for o in objs if not isinstance(o, IndicatorSource))
        db.flush()  # parents first: FK children need them (Postgres enforces)
        db.add_all(o for o in objs if isinstance(o, IndicatorSource))
        db.commit()


def _cve(cid: str, *, score: float | None = 5.0, pub: datetime = NOW, kev: bool = False,
         id_: uuid.UUID | None = None, rejected: bool = False) -> Cve:  # fmt: skip
    return Cve(
        id=id_ or uuid.uuid4(), cve_id=cid, title=f"t {cid}", description="d <script>x</script>",
        cvss_score=score, severity="high", affected_products=[["acme", "w"]], cwe_ids=["CWE-79"],
        published_at=pub, exploited_in_wild=kev, cisa_kev=kev,
        rejected=rejected,
    )  # fmt: skip


def _h(w: World, email: str = "viewer@a.test") -> dict[str, str]:
    return bearer(login(w, email))


GETS = ["/intel/indicators", "/intel/cves", "/intel/cves/CVE-2024-0001", "/intel/feeds"]


@pytest.mark.parametrize("path", GETS)
def test_auth_required(world: World, path: str) -> None:
    assert world.client.get(path).status_code == 401
    assert world.client.get(path, headers=bearer("garbage")).status_code == 401
    r = world.client.post("/intel/check", json={"type": "ip", "value": "5.6.7.8"})
    assert r.status_code == 401


def test_all_roles_and_orgs_read_the_same_global_data(world: World) -> None:
    _seed(world, [*_ind("ip", "5.6.7.8"), _cve("CVE-2024-0001")])
    for email in ("viewer@a.test", "admin@a.test", "admin@b.test"):
        h = _h(world, email)
        r = world.client.get("/intel/indicators", headers=h)
        assert r.status_code == 200 and len(r.json()["items"]) == 1
        assert world.client.get("/intel/cves", headers=h).json()["items"][0]["cve_id"]
        assert world.client.get("/intel/cves/CVE-2024-0001", headers=h).status_code == 200
        c = world.client.post("/intel/check", json={"type": "ip", "value": "5.6.7.8"}, headers=h)
        assert c.status_code == 200 and c.json()["found"] is True


def test_nosniff_header(world: World) -> None:
    _seed(world, [_cve("CVE-2024-0001")])
    h = _h(world)
    for path in ("/intel/indicators", "/intel/cves", "/intel/cves/CVE-2024-0001"):
        assert world.client.get(path, headers=h).headers["x-content-type-options"] == "nosniff"
    c = world.client.post("/intel/check", json={"type": "ip", "value": "5.6.7.8"}, headers=h)
    assert c.headers["x-content-type-options"] == "nosniff"


def test_description_returned_as_is_untransformed(world: World) -> None:
    _seed(world, [_cve("CVE-2024-0001")])
    r = world.client.get("/intel/cves/CVE-2024-0001", headers=_h(world))
    assert r.json()["description"] == "d <script>x</script>"
    assert "ai_summary" not in r.json()


def test_indicator_filters(world: World) -> None:
    old = NOW - timedelta(days=3)
    _seed(
        world,
        [
            *_ind("ip", "5.6.7.8", conf=0.9, sev="critical", cat="c2", sources=("a", "b")),
            *_ind("domain", "evil.example.net", conf=0.3, sev="low", cat="phishing", seen=old),
            *_ind("url", "http://x.example.net/p", conf=0.7, sev="high", sources=("urlhaus",)),
            *_ind("hash", "a" * 64, active=False),
        ],
    )
    h = _h(world)

    def vals(q: str) -> set[str]:
        r = world.client.get(f"/intel/indicators?{q}", headers=h)
        assert r.status_code == 200
        return {i["indicator_value"] for i in r.json()["items"]}

    assert vals("") == {"5.6.7.8", "evil.example.net", "http://x.example.net/p"}  # inactive hidden
    assert vals("type=ip") == {"5.6.7.8"}
    assert vals("category=phishing") == {"evil.example.net"}
    assert vals("severity=high") == {"http://x.example.net/p"}
    assert vals("min_confidence=0.7") == {"5.6.7.8", "http://x.example.net/p"}
    assert vals("source=b") == {"5.6.7.8"}
    assert vals("source=urlhaus") == {"evil.example.net", "http://x.example.net/p"}
    assert vals("since=" + (NOW - timedelta(days=1)).isoformat().replace("+", "%2B")) == {
        "5.6.7.8", "http://x.example.net/p"
    }  # fmt: skip
    assert vals("type=ip&min_confidence=0.95") == set()
    first = world.client.get("/intel/indicators?type=ip", headers=h).json()["items"][0]
    assert [s["source"] for s in first["sources"]] == ["a", "b"]


@pytest.mark.parametrize(
    "q",
    ["type=email", "severity=urgent", "min_confidence=1.5", "min_confidence=-1", "limit=0",
     "limit=201", "since=garbage", "cursor=!!!", "since=0001-01-01T00:00:00%2B05:00"],
)  # fmt: skip
def test_bad_query_params(world: World, q: str) -> None:
    assert world.client.get(f"/intel/indicators?{q}", headers=_h(world)).status_code in (400, 422)


def test_indicator_keyset_pagination_with_ties(world: World) -> None:
    objs: list[Any] = []
    for n in range(7):  # 5 share one last_seen (ties), 2 are older
        seen = NOW if n < 5 else NOW - timedelta(hours=n)
        objs += _ind("ip", f"5.6.7.{n + 1}", seen=seen)
    _seed(world, objs)
    h = _h(world)
    got: list[str] = []
    cursor = ""
    for _ in range(10):
        r = world.client.get(f"/intel/indicators?limit=2&cursor={cursor}", headers=h).json()
        got += [i["id"] for i in r["items"]]
        if not r["next_cursor"]:
            break
        cursor = r["next_cursor"]
    assert len(got) == 7 and len(set(got)) == 7  # no duplicates, nothing skipped
    full = world.client.get("/intel/indicators?limit=200", headers=h).json()["items"]
    assert got == [i["id"] for i in full]
    ties = [i["id"] for i in full[:5]]
    assert ties == sorted(ties, reverse=True)  # ordered (last_seen desc, id desc)
    exact = world.client.get("/intel/indicators?limit=7", headers=h).json()
    assert len(exact["items"]) == 7 and exact["next_cursor"] is None


def test_check_recommendations(world: World) -> None:
    _seed(
        world,
        [
            *_ind("ip", "5.6.7.8", conf=0.85, sev="critical", sources=("a", "b")),
            *_ind("ip", "5.6.7.9", conf=0.8, sev="high"),
            *_ind("ip", "5.6.7.10", conf=0.79, sev="critical"),
            *_ind("ip", "5.6.7.11", conf=0.95, sev="medium"),
            *_ind("domain", "evil.example.net", conf=0.9, sev="high"),
            *_ind("hash", "a" * 64, conf=0.99, sev="critical", active=False),
        ],
    )
    h = _h(world)

    def chk(kind: str, value: str) -> dict[str, Any]:
        r = world.client.post("/intel/check", json={"type": kind, "value": value}, headers=h)
        assert r.status_code == 200
        body: dict[str, Any] = r.json()
        return body

    a = chk("ip", "5.6.7.8")
    assert a == {
        "found": True, "category": "malware", "severity": "critical", "confidence": 0.85,
        "sources": ["a", "b"], "recommendation": "BLOCK",
    }  # fmt: skip
    assert chk("ip", "5.6.7.9")["recommendation"] == "BLOCK"
    assert chk("ip", "5.6.7.10")["recommendation"] == "MONITOR"  # confidence too low
    assert chk("ip", "5.6.7.11")["recommendation"] == "MONITOR"  # severity too low
    assert chk("domain", "EVIL.Example.NET.")["recommendation"] == "BLOCK"  # canonicalized
    assert chk("ip", "5.6.7.99") == {
        "found": False, "category": None, "severity": None, "confidence": None, "sources": [],
        "recommendation": "NONE",
    }  # fmt: skip
    assert chk("hash", "a" * 64)["found"] is False  # inactive indicators are not matched


@pytest.mark.parametrize(
    "body",
    [{"type": "ip", "value": "127.0.0.1"}, {"type": "ip", "value": "10.0.0.1"},
     {"type": "domain", "value": "localhost"}, {"type": "url", "value": "http://u:p@a.net/"},
     {"type": "hash", "value": "zz"}, {"type": "email", "value": "a@b.c"},
     {"type": "ip", "value": "5.6.7.8", "org_id": "x"}, {"type": "ip", "value": ""},
     {"type": "ip", "value": "1" * 3000}, {"type": "ip"}],
)  # fmt: skip
def test_check_rejects_bad_input(world: World, body: dict[str, str]) -> None:
    assert world.client.post("/intel/check", json=body, headers=_h(world)).status_code == 422


def test_cves_filters_and_pagination_with_ties(world: World) -> None:
    objs = [
        _cve("CVE-2024-0001", score=9.8, kev=True, pub=NOW - timedelta(days=10)),
        _cve("CVE-2024-0002", score=4.0),
        _cve("CVE-2024-0003", score=None),
        *[_cve(f"CVE-2024-01{n:02d}", score=7.0) for n in range(5)],  # 5 ties on published_at
    ]
    _seed(world, objs)
    h = _h(world)

    def ids(q: str) -> set[str]:
        r = world.client.get(f"/intel/cves?{q}", headers=h)
        assert r.status_code == 200
        return {c["cve_id"] for c in r.json()["items"]}

    assert ids("cvss_min=9") == {"CVE-2024-0001"}
    assert len(ids("cvss_min=4")) == 7  # NULL score excluded
    assert ids("kev=true") == {"CVE-2024-0001"} == ids("exploited=true")
    assert len(ids("kev=false")) == 7
    since = (NOW - timedelta(days=1)).isoformat().replace("+", "%2B")
    assert "CVE-2024-0001" not in ids(f"since={since}")
    got: list[str] = []
    cursor = ""
    for _ in range(10):
        r = world.client.get(f"/intel/cves?limit=3&cursor={cursor}", headers=h).json()
        got += [c["cve_id"] for c in r["items"]]
        if not r["next_cursor"]:
            break
        cursor = r["next_cursor"]
    assert len(got) == 8 and len(set(got)) == 8 and got[-1] == "CVE-2024-0001"  # oldest last
    assert world.client.get("/intel/cves?cvss_min=11", headers=h).status_code == 422


def test_get_cve(world: World) -> None:
    _seed(world, [_cve("CVE-2024-0001", score=9.8, kev=True)])
    h = _h(world)
    body = world.client.get("/intel/cves/CVE-2024-0001", headers=h).json()
    assert body["cvss_score"] == 9.8 and body["cisa_kev"] is True
    assert body["affected_products"] == [["acme", "w"]] and body["cwe_ids"] == ["CWE-79"]
    assert world.client.get("/intel/cves/CVE-2024-9999", headers=h).status_code == 404
    for bad in ("cve-2024-0001", "CVE-24-1", "CVE-2024-0001%20x", "x"):
        assert world.client.get(f"/intel/cves/{bad}", headers=h).status_code == 422


def test_feeds_admin_only_and_health(world: World) -> None:
    now = datetime.now(UTC)
    _seed(
        world,
        [
            IntelSource(name="ok_feed", source_type="blocklist", enabled=True, fetch_interval=3600,
                        last_fetched=now, last_success=now, consecutive_failures=0,
                        reliability=0.6),
            IntelSource(name="bad_feed", source_type="cve", enabled=True, fetch_interval=3600,
                        last_fetched=now, last_success=now - timedelta(hours=1),
                        last_error="HTTP 503", consecutive_failures=3, reliability=0.9),
            IntelSource(name="old_feed", source_type="cve", enabled=True, fetch_interval=60,
                        last_success=now - timedelta(hours=1), consecutive_failures=0,
                        reliability=0.9),
            IntelSource(name="off_feed", source_type="cve", enabled=False, fetch_interval=60,
                        consecutive_failures=0, reliability=0.9),
            IntelSource(name="new_feed", source_type="cve", enabled=True, fetch_interval=60,
                        consecutive_failures=0, reliability=0.9),
        ],
    )  # fmt: skip
    assert world.client.get("/intel/feeds", headers=_h(world, "viewer@a.test")).status_code == 403
    r = world.client.get("/intel/feeds", headers=_h(world, "admin@a.test"))
    assert r.status_code == 200
    by = {f["name"]: f for f in r.json()}
    assert [f["name"] for f in r.json()] == sorted(by)
    assert {k: v["health"] for k, v in by.items()} == {
        "ok_feed": "ok", "bad_feed": "failing", "old_feed": "degraded",
        "off_feed": "disabled", "new_feed": "never_run",
    }  # fmt: skip
    assert by["bad_feed"]["last_error"] == "HTTP 503"
    assert by["bad_feed"]["consecutive_failures"] == 3
    assert set(by["ok_feed"]) == {
        "name", "source_type", "enabled", "last_fetched", "last_success", "last_error",
        "consecutive_failures", "health", "disabled_reason", "next_run_at", "indicator_count",
    }  # no reliability/ids/secrets exposed


def test_no_write_methods(world: World) -> None:
    h = _h(world, "admin@a.test")
    for path in ("/intel/indicators", "/intel/cves", "/intel/feeds", "/intel/fetch"):
        for method in ("post", "put", "patch", "delete"):
            r = getattr(world.client, method)(path, headers=h)
            assert r.status_code in (404, 405)


def test_check_matches_the_canonical_url_form(world: World) -> None:
    _seed(world, _ind("url", "http://evil.example.net/Path?q=1", conf=0.9, sev="high"))
    h = _h(world)
    for raw in ("HTTP://EVIL.Example.NET.:80/Path?q=1#frag", "http://evil.example.net/Path?q=1"):
        r = world.client.post("/intel/check", json={"type": "url", "value": raw}, headers=h)
        assert r.status_code == 200 and r.json()["recommendation"] == "BLOCK", raw
    r = world.client.post(
        "/intel/check", json={"type": "url", "value": "http://evil.example.net/path?q=1"}, headers=h
    )
    assert r.json()["found"] is False  # path stays case-sensitive


def test_rejected_cves_hidden_by_default(world: World) -> None:
    _seed(world, [_cve("CVE-2024-0001"), _cve("CVE-2024-0002", rejected=True)])
    h = _h(world)

    def ids(q: str) -> set[str]:
        r = world.client.get(f"/intel/cves{q}", headers=h)
        assert r.status_code == 200
        return {c["cve_id"] for c in r.json()["items"]}

    assert ids("") == {"CVE-2024-0001"}
    assert ids("?include_rejected=true") == {"CVE-2024-0001", "CVE-2024-0002"}
    body = world.client.get("/intel/cves/CVE-2024-0002", headers=h).json()
    assert body["rejected"] is True  # a direct lookup still says so, it never looks live


def test_check_sanitizes_like_ingest(world: World) -> None:
    _seed(world, _ind("domain", "evil.example.net", conf=0.9, sev="high"))
    h = _h(world)
    forms = (
        "evil.example.net", "\uff45\uff56\uff49\uff4c.example.net",
        "ev\u200bil.exam\u2060ple.net",
    )
    for raw in forms:
        r = world.client.post("/intel/check", json={"type": "domain", "value": raw}, headers=h)
        assert r.status_code == 200 and r.json()["found"] is True, raw


def test_check_value_that_cleans_to_invalid_is_422(world: World) -> None:
    h = _h(world)
    bad = (
        ("domain", "\u200b\u2060"), ("ip", "\uff11\uff12\uff17.0.0.1"),
        ("domain", "\uff4c\uff4f\uff43\uff41\uff4c\uff48\uff4f\uff53\uff54"),
    )
    for kind, raw in bad:
        r = world.client.post("/intel/check", json={"type": kind, "value": raw}, headers=h)
        assert r.status_code == 422, raw


def test_deleting_an_indicator_cascades_to_its_sources(world: World) -> None:
    objs = _ind("ip", "5.6.7.8", sources=("a", "b"))
    ind_id = objs[0].id
    _seed(world, objs)
    with world.db() as db:
        db.delete(db.get(ThreatIndicator, ind_id))
        db.commit()
        assert db.query(IndicatorSource).count() == 0
