"""Ingestion: idempotency, corroboration, feed isolation, caps. MockTransport only (no network)."""

import json
import logging
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from pydantic import SecretStr
from sqlalchemy import func, select
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from gateway.intel import __main__ as cli
from gateway.intel import ingest
from gateway.intel.feeds import CisaKev, Feed, Nvd, UrlHaus
from gateway.intel.fetch import make_client
from gateway.intel.ingest import RunResult, recompute_stale, run, run_feed
from gateway.models import Cve, IndicatorSource, IntelSource, ThreatIndicator

from conftest import World

Handler = Callable[[httpx.Request], httpx.Response]
NVD_KEY = "synthetic-nvd-key-0123456789"


def _urlhaus_body(*, rows: int = 2) -> bytes:
    added = (datetime.now(UTC) - timedelta(days=1)).strftime("%Y-%m-%d %H:%M:%S")
    lines = ["# header"]
    for i in range(rows):
        lines.append(
            f'"{i}","{added}","http://host{i}.example.net/p","online","{added}",'
            f'"malware_download","elf,t{i}","https://urlhaus.abuse.ch/url/{i}/","r"'
        )
    lines.append(lines[1])  # duplicate row
    return "\n".join(lines).encode()


def _kev_body(cid: str = "CVE-2024-0001") -> bytes:
    return json.dumps(
        {
            "vulnerabilities": [
                {
                    "cveID": cid, "vendorProject": "Acme", "product": "Widget",
                    "vulnerabilityName": "Acme Widget RCE", "dateAdded": "2024-03-01",
                    "shortDescription": "KEV short text.",
                }
            ]
        }
    ).encode()  # fmt: skip


def _nvd_body(cid: str = "CVE-2024-0001", total: int = 1) -> bytes:
    return json.dumps(
        {
            "resultsPerPage": 200, "startIndex": 0, "totalResults": total,
            "vulnerabilities": [
                {
                    "cve": {
                        "id": cid, "published": "2024-02-01T00:00:00.000",
                        "lastModified": "2024-02-02T00:00:00.000",
                        "descriptions": [{"lang": "en", "value": "NVD long text."}],
                        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 8.1}}]},
                    }
                }
            ],
        }
    ).encode()  # fmt: skip


def _router(routes: dict[str, Handler]) -> httpx.MockTransport:
    def h(req: httpx.Request) -> httpx.Response:
        return routes[req.url.host](req)

    return httpx.MockTransport(h)


def _ok(body: bytes) -> Handler:
    return lambda req: httpx.Response(200, content=body)


class Other(UrlHaus):
    """A second, distinct source reporting the same URLs (for corroboration)."""

    name = "othersrc"
    url = "https://other.example.org/feed.csv"


def _one(w: World, feed: Feed, body: bytes, **over: object) -> RunResult:
    s = w.settings.model_copy(update=over)
    t = httpx.MockTransport(lambda req: httpx.Response(200, content=body))
    with make_client(s, transport=t) as c:
        return run_feed(w.app.state.session_factory, c, feed, s, sleep=_nosleep)


def _rows(w: World) -> list[ThreatIndicator]:
    with w.db() as db:
        return list(db.scalars(select(ThreatIndicator).order_by(ThreatIndicator.indicator_value)))


def _count(w: World, model: Any) -> int:
    with w.db() as db:
        return int(db.scalar(select(func.count()).select_from(model)) or 0)


def test_ingest_idempotent_and_updates_last_seen(world: World) -> None:
    r1 = _one(world, UrlHaus(), _urlhaus_body())
    assert r1.ok and r1.rows == 3  # includes the duplicate row; it dedupes on write
    first = _rows(world)
    assert [r.indicator_value for r in first] == [
        "http://host0.example.net/p",
        "http://host1.example.net/p",
    ]
    assert all(r.is_active and r.confidence == pytest.approx(0.7) for r in first)
    assert first[0].tags == ["elf", "t0"]
    ids = {r.id for r in first}
    stamp = first[0].last_seen
    r2 = _one(world, UrlHaus(), _urlhaus_body())
    assert r2.ok
    second = _rows(world)
    assert {r.id for r in second} == ids and len(second) == 2
    assert second[0].last_seen > stamp
    assert _count(world, IndicatorSource) == 2  # not duplicated
    with world.db() as db:
        src = db.scalars(select(IntelSource).where(IntelSource.name == "urlhaus")).one()
    assert src.last_success is not None and src.last_error is None
    assert src.consecutive_failures == 0 and src.source_type == "blocklist"


def test_corroboration_raises_confidence(world: World) -> None:
    _one(world, UrlHaus(), _urlhaus_body(rows=1))
    assert _rows(world)[0].confidence == pytest.approx(0.7)
    assert _one(world, Other(), _urlhaus_body(rows=1)).ok
    row = _rows(world)[0]
    assert row.confidence == pytest.approx(0.85)  # 0.60 + 0.15 corroboration + 0.10 fresh
    with world.db() as db:
        names = sorted(db.scalars(select(IndicatorSource.source)))
    assert names == ["othersrc", "urlhaus"]
    _one(world, Other(), _urlhaus_body(rows=1))  # same source again: no extra bonus
    assert _rows(world)[0].confidence == pytest.approx(0.85)
    assert _count(world, IndicatorSource) == 2 and _count(world, ThreatIndicator) == 1


def test_stale_confidence_when_not_reseen_is_recomputed_on_sighting(world: World) -> None:
    _one(world, UrlHaus(), _urlhaus_body(rows=1))
    with world.db() as db:
        row = db.scalars(select(ThreatIndicator)).one()
        row.last_seen = datetime.now(UTC) - timedelta(days=40)
        db.commit()
    _one(world, UrlHaus(), _urlhaus_body(rows=1))
    assert _rows(world)[0].confidence == pytest.approx(0.7)  # fresh sighting restores recency


def test_failing_feed_does_not_stop_others_and_leaks_nothing(
    world: World, caplog: pytest.LogCaptureFixture
) -> None:
    secret = "leak-token-abc"

    def kev(req: httpx.Request) -> httpx.Response:
        return httpx.Response(503, headers={"X-Secret": secret}, content=secret.encode())

    t = _router(
        {
            "www.cisa.gov": kev,
            "urlhaus.abuse.ch": _ok(_urlhaus_body()),
            "services.nvd.nist.gov": _ok(_nvd_body()),
        }
    )
    caplog.set_level(logging.DEBUG)
    with make_client(world.settings, transport=t) as c:
        res = run(
            world.app.state.session_factory, world.settings, ["cisa_kev", "urlhaus", "nvd"], c
        )
    assert [(r.feed, r.ok) for r in res] == [("cisa_kev", False), ("urlhaus", True), ("nvd", True)]
    assert len(_rows(world)) == 2 and _count(world, Cve) == 1
    with world.db() as db:
        kev_row = db.scalars(select(IntelSource).where(IntelSource.name == "cisa_kev")).one()
        dump = " ".join(
            f"{s.name} {s.last_error} {s.source_type}" for s in db.scalars(select(IntelSource))
        )
    assert kev_row.last_error == "HTTP 503" and kev_row.consecutive_failures == 1
    assert kev_row.last_success is None and kev_row.last_fetched is not None
    assert secret not in dump and secret not in caplog.text and secret not in str(res)
    # second failure increments, then a success resets
    with make_client(world.settings, transport=t) as c:
        run(world.app.state.session_factory, world.settings, ["cisa_kev"], c)
    t2 = _router({"www.cisa.gov": _ok(_kev_body())})
    with make_client(world.settings, transport=t2) as c:
        run(world.app.state.session_factory, world.settings, ["cisa_kev"], c)
    with world.db() as db:
        row = db.scalars(select(IntelSource).where(IntelSource.name == "cisa_kev")).one()
    assert row.consecutive_failures == 0 and row.last_error is None


def test_unparseable_and_oversized_feeds_are_recorded_with_fixed_labels(world: World) -> None:
    assert _one(world, CisaKev(), b"<html>not json</html>").error == "unparseable response"
    big = _one(world, UrlHaus(), b"x" * 4096, intel_max_response_bytes=1024)
    assert big.error == "response too large" and not big.ok


def test_nvd_key_only_in_header_and_never_stored_or_logged(
    world: World, caplog: pytest.LogCaptureFixture
) -> None:
    s = world.settings.model_copy(update={"nvd_api_key": SecretStr(NVD_KEY)})
    seen: list[httpx.Request] = []

    def h(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        if len(seen) == 1:
            return httpx.Response(500, content=f"echo {NVD_KEY}".encode())
        return httpx.Response(200, content=_nvd_body())

    caplog.set_level(logging.DEBUG)
    with make_client(s, transport=httpx.MockTransport(h)) as c:
        bad = run_feed(world.app.state.session_factory, c, Nvd(), s)
        good = run_feed(world.app.state.session_factory, c, Nvd(), s)
    assert not bad.ok and good.ok
    for r in seen:
        assert r.headers["apiKey"] == NVD_KEY
        assert NVD_KEY not in str(r.url) and NVD_KEY not in r.content.decode()
    with world.db() as db:
        objs: list[object] = [
            *db.scalars(select(IntelSource)),
            *db.scalars(select(Cve)),
            *db.scalars(select(ThreatIndicator)),
        ]
        dump = json.dumps([[str(v) for v in vars(o).values()] for o in objs])
    assert NVD_KEY not in dump + caplog.text + str(bad) + str(good)
    # without a key: no header at all
    seen.clear()
    with make_client(world.settings, transport=httpx.MockTransport(h)) as c:
        run_feed(world.app.state.session_factory, c, Nvd(), world.settings)
    assert "apiKey" not in seen[0].headers


def test_nvd_paging_is_hard_capped(world: World) -> None:
    calls: list[str] = []

    def h(req: httpx.Request) -> httpx.Response:
        calls.append(req.url.params["startIndex"])
        return httpx.Response(
            200, content=_nvd_body(cid=f"CVE-2024-{len(calls):04d}", total=10**9)
        )

    with make_client(world.settings, transport=httpx.MockTransport(h)) as c:
        r = run_feed(
            world.app.state.session_factory, c, Nvd(), world.settings, sleep=_nosleep
        )
    assert r.ok and len(calls) == Nvd.max_pages == 10
    assert calls[:3] == ["0", "200", "400"]
    assert _count(world, Cve) == 10


def test_global_row_cap(world: World) -> None:
    r = _one(world, UrlHaus(), _urlhaus_body(rows=5), intel_max_rows_per_run=2)
    assert r.ok and r.rows == 2 and len(_rows(world)) == 2
    t = _router({"www.cisa.gov": _ok(_kev_body()), "urlhaus.abuse.ch": _ok(_urlhaus_body())})
    s = world.settings.model_copy(update={"intel_max_rows_per_run": 3})
    with make_client(s, transport=t) as c:  # budget is shared across feeds in one run
        res = run(world.app.state.session_factory, s, ["urlhaus", "cisa_kev"], c)
    assert [r.rows for r in res] == [3, 0]


def test_batches_commit_in_bounded_chunks(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("gateway.intel.ingest.BATCH", 2)
    assert _one(world, UrlHaus(), _urlhaus_body(rows=5)).ok
    assert len(_rows(world)) == 5


def test_cve_merge_kev_and_nvd_either_order(world: World) -> None:
    _one(world, CisaKev(), _kev_body())
    _one(world, Nvd(), _nvd_body())
    with world.db() as db:
        c = db.scalars(select(Cve)).one()
    assert c.cisa_kev and c.exploited_in_wild  # NVD never clears KEV flags
    assert c.cvss_score == 8.1 and c.severity == "high" and c.description == "NVD long text."
    _one(world, CisaKev(), _kev_body())  # KEV later never overwrites NVD's fields
    with world.db() as db:
        c = db.scalars(select(Cve)).one()
        assert c.description == "NVD long text." and c.cvss_score == 8.1
        assert db.scalar(select(func.count()).select_from(Cve)) == 1
    # NVD first, KEV second on a different CVE
    _one(world, Nvd(), _nvd_body("CVE-2024-0009"))
    _one(world, CisaKev(), _kev_body("CVE-2024-0009"))
    with world.db() as db:
        c2 = db.scalars(select(Cve).where(Cve.cve_id == "CVE-2024-0009")).one()
    assert c2.cisa_kev and c2.cvss_score == 8.1 and c2.description == "NVD long text."


def test_expiry_only_deactivates_never_deletes(world: World) -> None:
    _one(world, UrlHaus(), _urlhaus_body(rows=1))
    with world.db() as db:
        row = db.scalars(select(ThreatIndicator)).one()
        row.expiry = datetime.now(UTC) - timedelta(days=1)
        db.commit()
    assert _one(world, CisaKev(), _kev_body()).ok  # a run of any feed applies expiry
    rows = _rows(world)
    assert len(rows) == 1 and rows[0].is_active is False


def test_feed_never_deletes_indicators_missing_from_later_runs(world: World) -> None:
    _one(world, UrlHaus(), _urlhaus_body(rows=3))
    _one(world, UrlHaus(), _urlhaus_body(rows=1))
    assert len(_rows(world)) == 3


def test_disabled_feed_is_not_fetched(world: World) -> None:
    _one(world, UrlHaus(), _urlhaus_body())
    with world.db() as db:
        db.scalars(select(IntelSource)).one().enabled = False
        db.commit()
    called: list[int] = []

    def h(req: httpx.Request) -> httpx.Response:
        called.append(1)
        return httpx.Response(200, content=b"")

    with make_client(world.settings, transport=httpx.MockTransport(h)) as c:
        r = run_feed(world.app.state.session_factory, c, UrlHaus(), world.settings)
    assert called == [] and r.error == "disabled"


def test_hostile_values_never_reach_the_db(world: World) -> None:
    added = (datetime.now(UTC) - timedelta(days=1)).strftime("%Y-%m-%d %H:%M:%S")
    rows = ["http://127.0.0.1/x", "http://localhost/y", "http://u:p@bad.example.net/z"]
    body = "\n".join(
        f'"{i}","{added}","{u}","online","{added}","t","","https://urlhaus.abuse.ch/","r"'
        for i, u in enumerate(rows)
    ).encode()
    r = _one(world, UrlHaus(), body)
    assert r.ok and r.rows == 0 and _rows(world) == []


def test_cli_rejects_unknown_feed(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as e:
        cli.main(["run", "evil"])
    assert e.value.code == 2


# ---------- review fixes ----------


def _aware(d: datetime) -> datetime:
    return d.replace(tzinfo=UTC) if d.tzinfo is None else d


def _urlhaus_rows(*urls: str, added: str | None = None) -> bytes:
    added = added or (datetime.now(UTC) - timedelta(days=1)).strftime("%Y-%m-%d %H:%M:%S")
    return "\n".join(
        f'"{i}","{added}","{u}","online","{added}","mw","t","https://urlhaus.abuse.ch/","r"'
        for i, u in enumerate(urls)
    ).encode()


def _nvd_with(cid: str, **cve_over: Any) -> bytes:
    doc = json.loads(_nvd_body(cid))
    doc["vulnerabilities"][0]["cve"].update(cve_over)
    return json.dumps(doc).encode()


def _age(w: World, source: str | None, days: int) -> None:
    """Move the sighting (all indicators, or only `source`'s link) and last_seen into the past."""
    old = datetime.now(UTC) - timedelta(days=days)
    with w.db() as db:
        for link in db.scalars(select(IndicatorSource)):
            if source is None or link.source == source:
                link.last_seen = old
        if source is None:
            for r in db.scalars(select(ThreatIndicator)):
                r.last_seen = old
        db.commit()


def _nosleep(seconds: float) -> None:
    return None


def test_batch_merge_dedupes_tags_in_order(world: World) -> None:
    body = _urlhaus_rows("http://h.example.net/a", "http://h.example.net/a").replace(
        b'"t"', b'"x,t,x"'
    )
    assert _one(world, UrlHaus(), body).ok
    assert _rows(world)[0].tags == ["x", "t"]
    assert _one(world, UrlHaus(), body).ok  # merging with stored tags does not duplicate either
    assert _rows(world)[0].tags == ["x", "t"]


def test_old_sighting_decays_and_gets_stale_penalty(world: World) -> None:
    _one(world, UrlHaus(), _urlhaus_rows("http://h.example.net/a"))
    assert _rows(world)[0].confidence == pytest.approx(0.7)
    _age(world, None, 40)
    assert recompute_stale(world.app.state.session_factory) == 1
    assert _rows(world)[0].confidence == pytest.approx(0.4)  # 0.60 - 0.20 stale
    assert recompute_stale(world.app.state.session_factory) == 0  # stable: nothing to rewrite
    assert len(_rows(world)) == 1 and _rows(world)[0].is_active  # never deletes or deactivates


def test_recompute_stale_batches(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("gateway.intel.ingest.BATCH", 2)
    _one(world, UrlHaus(), _urlhaus_rows(*(f"http://h{i}.example.net/a" for i in range(5))))
    _age(world, None, 40)
    assert recompute_stale(world.app.state.session_factory) == 5
    assert all(r.confidence == pytest.approx(0.4) for r in _rows(world))


def test_resighting_does_not_stack_bonuses_or_use_stale_corroboration(world: World) -> None:
    body = _urlhaus_rows("http://h.example.net/a")
    _one(world, UrlHaus(), body)
    _one(world, Other(), body)
    assert _rows(world)[0].confidence == pytest.approx(0.85)
    _age(world, "othersrc", 40)  # the corroborating source has not been seen for 40 days
    _one(world, UrlHaus(), body)
    assert _rows(world)[0].confidence == pytest.approx(0.7)  # no corroboration, no stacking
    _one(world, UrlHaus(), body)
    assert _rows(world)[0].confidence == pytest.approx(0.7)
    _one(world, Other(), body)  # corroborator seen again: back to 0.85, not above
    assert _rows(world)[0].confidence == pytest.approx(0.85)


def test_urlhaus_unparseable_date_gets_expiry_never_null(world: World) -> None:
    body = _urlhaus_rows("http://a.example.net/x", added="9999-12-31 00:00:00") + b"\n" + (
        _urlhaus_rows("http://b.example.net/x", added="garbage")
    )
    assert _one(world, UrlHaus(), body).rows == 2
    rows = _rows(world)
    assert len(rows) == 2
    for r in rows:
        assert r.expiry is not None and r.is_active
        exp = _aware(r.expiry)
        assert datetime.now(UTC) + timedelta(days=29) < exp < datetime.now(UTC) + timedelta(days=31)


def test_poisoned_record_counts_as_skipped_and_run_succeeds(world: World) -> None:
    doc = json.loads(_nvd_body("CVE-2024-0001"))
    bad = json.loads(_nvd_body("CVE-2024-0002"))["vulnerabilities"][0]
    bad["cve"]["metrics"] = {"cvssMetricV31": [{"cvssData": {"baseScore": 10**400}}]}
    doc["vulnerabilities"].append(bad)
    r = _one(world, Nvd(), json.dumps(doc).encode())
    assert r.ok and r.rows == 1 and r.skipped == 1
    assert _count(world, Cve) == 1


def test_csv_error_records_partial_with_fixed_label(world: World) -> None:
    big = b'"1","2024-03-01","http://a.example.net/' + b"x" * 200_000 + b'"'
    r = _one(world, UrlHaus(), _urlhaus_body(rows=1) + b"\n" + big)
    assert r.ok and r.error == "partial (1 skipped)" and len(_rows(world)) == 1
    with world.db() as db:
        src = db.scalars(select(IntelSource)).one()
    assert src.last_error == "partial (1 skipped)" and src.last_success is not None
    assert src.consecutive_failures == 0
    assert _one(world, UrlHaus(), _urlhaus_body(rows=1)).error is None  # a clean run clears it


def test_protected_destinations_are_refused_and_counted(world: World) -> None:
    body = _urlhaus_rows(
        "http://8.8.8.8/x", "http://urlhaus.abuse.ch/x", "http://github.io/x",
        "http://owner.example.net/x", "http://ok.example.net/x",
    )
    r = _one(world, UrlHaus(), body, protected_domains=["owner.example.net"])
    assert r.ok and r.protected == 4
    assert [x.indicator_value for x in _rows(world)] == ["http://ok.example.net/x"]


def test_first_run_race_on_intel_source_is_handled(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = Session.flush
    raced: list[int] = []

    def flush(self: Session, objects: Sequence[Any] | None = None) -> None:
        if not raced and any(isinstance(o, IntelSource) for o in self.new):
            raced.append(1)  # a concurrent job inserts the same feed row first
            with world.db() as other:
                other.add(
                    IntelSource(
                        name="urlhaus", source_type="blocklist", enabled=True, fetch_interval=3600,
                        consecutive_failures=0, reliability=0.6,
                    )
                )
                other.commit()
        real(self, objects)

    monkeypatch.setattr(Session, "flush", flush)
    r = _one(world, UrlHaus(), _urlhaus_body())
    assert raced and r.ok and r.rows == 3
    assert _count(world, IntelSource) == 1 and len(_rows(world)) == 2


def test_run_feed_never_raises_and_run_all_continues(
    world: World, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    real = ingest._source_row
    secret = "db-secret-password"

    def boom(db: Session, feed: Feed) -> IntelSource:
        if feed.name == "cisa_kev":  # setup AND the failure-recording attempt both fail
            raise OperationalError("SELECT 1", {}, Exception(secret))
        return real(db, feed)

    monkeypatch.setattr(ingest, "_source_row", boom)
    t = _router({"www.cisa.gov": _ok(_kev_body()), "urlhaus.abuse.ch": _ok(_urlhaus_body())})
    caplog.set_level(logging.DEBUG)
    with make_client(world.settings, transport=t) as c:
        res = run(world.app.state.session_factory, world.settings, ["cisa_kev", "urlhaus"], c)
    assert [(r.feed, r.ok) for r in res] == [("cisa_kev", False), ("urlhaus", True)]
    assert res[0].error == "database error"
    assert secret not in caplog.text and secret not in str(res)
    assert len(_rows(world)) == 2 and _count(world, Cve) == 0


def test_run_feed_never_raises_when_session_factory_fails(world: World) -> None:
    def factory() -> Session:
        raise OperationalError("SELECT 1", {}, Exception("down"))

    s = world.settings
    with make_client(s, transport=_router({"www.cisa.gov": _ok(_kev_body())})) as c:
        r = run_feed(factory, c, CisaKev(), s)  # type: ignore[arg-type]
    assert not r.ok and r.error == "database error"


def test_rate_limited_label_and_retry_after_is_honored_once(world: World) -> None:
    calls: list[int] = []
    sleeps: list[float] = []

    def h(req: httpx.Request) -> httpx.Response:
        calls.append(1)
        if len(calls) == 1:
            return httpx.Response(429, headers={"Retry-After": "3"})
        return httpx.Response(200, content=_kev_body())

    with make_client(world.settings, transport=httpx.MockTransport(h)) as c:
        r = run_feed(world.app.state.session_factory, c, CisaKev(), world.settings,
                     sleep=sleeps.append)  # fmt: skip
    assert r.ok and sleeps == [3.0] and len(calls) == 2
    always = httpx.MockTransport(lambda req: httpx.Response(429, content=b"SECRET"))
    sleeps.clear()
    with make_client(world.settings, transport=always) as c:
        r2 = run_feed(world.app.state.session_factory, c, CisaKev(), world.settings,
                      sleep=sleeps.append)  # fmt: skip
    assert not r2.ok and r2.error == "rate_limited" and sleeps == [30.0]
    with world.db() as db:
        row = db.scalars(select(IntelSource)).one()
    assert row.last_error == "rate_limited" and row.consecutive_failures == 1


def test_nvd_without_key_sleeps_between_pages_with_key_does_not(world: World) -> None:
    def h(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=_nvd_body(total=10**9))

    sleeps: list[float] = []
    with make_client(world.settings, transport=httpx.MockTransport(h)) as c:
        run_feed(world.app.state.session_factory, c, Nvd(), world.settings, sleep=sleeps.append)
    assert sleeps == [6.5] * 9  # between 10 pages, never before the first
    keyed = world.settings.model_copy(update={"nvd_api_key": SecretStr(NVD_KEY)})
    sleeps.clear()
    with make_client(keyed, transport=httpx.MockTransport(h)) as c:
        run_feed(world.app.state.session_factory, c, Nvd(), keyed, sleep=sleeps.append)
    assert sleeps == []


def test_nvd_update_without_metrics_keeps_score_and_rejected_is_flagged(world: World) -> None:
    _one(world, Nvd(), _nvd_body())
    _one(world, CisaKev(), _kev_body())
    _one(world, Nvd(), _nvd_with("CVE-2024-0001", metrics={}))
    with world.db() as db:
        c = db.scalars(select(Cve)).one()
    assert c.cvss_score == 8.1 and c.severity == "high"  # not overwritten with None
    assert c.cisa_kev and c.exploited_in_wild and c.rejected is False  # KEV flags are sticky
    _one(world, Nvd(), _nvd_with("CVE-2024-0001", vulnStatus="Rejected", metrics={}))
    with world.db() as db:
        c = db.scalars(select(Cve)).one()
    assert c.rejected is True and c.cisa_kev  # flagged, not deleted, KEV still sticky
    _one(world, Nvd(), _nvd_with("CVE-2024-0007", vulnStatus="Rejected"))
    with world.db() as db:
        new = db.scalars(select(Cve).where(Cve.cve_id == "CVE-2024-0007")).one()
    assert new.rejected is True
