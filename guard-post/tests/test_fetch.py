"""Fetcher SSRF controls, caps and error labels. No real network: MockTransport only."""

import json
from collections.abc import Callable
from typing import Any

import httpx
import pytest
from conftest import SENSOR_KEY, Env, resp

from guard_post import fetch as fetch_mod
from guard_post.fetch import Fetcher, FetchError, RateLimited

MakeEnv = Callable[..., Env]


def fetcher(env: Env, handler: Callable[[httpx.Request], httpx.Response]) -> Fetcher:
    return Fetcher(env.cfg, httpx.MockTransport(handler))


def test_pull_sends_key_and_have_seq(env: Env) -> None:
    seen: list[httpx.Request] = []

    def h(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return resp(200, b'{"status": "unchanged", "seq": 7}')

    r = fetcher(env, h).pull(7)
    assert r.status == "unchanged" and r.seq == 7
    assert seen[0].url == "https://cloud.example/sensor/deploy/current?have_seq=7"
    assert seen[0].headers["x-skynet-sensor-key"] == SENSOR_KEY
    fetcher(env, h).pull(None)
    assert seen[1].url.query == b""


def test_redirects_are_not_followed(env: Env) -> None:
    calls: list[str] = []

    def h(req: httpx.Request) -> httpx.Response:
        calls.append(str(req.url))
        return httpx.Response(302, headers={"location": "https://evil.example/x"})

    with pytest.raises(FetchError, match="redirect_refused"):
        fetcher(env, h).pull(None)
    assert calls == ["https://cloud.example/sensor/deploy/current"]  # the key never left


def test_response_size_cap_while_streaming(make_env: MakeEnv) -> None:
    env = make_env(max_response_bytes=2048)
    big = b"x" * 5000
    with pytest.raises(FetchError, match="response_too_large"):  # declared
        fetcher(env, lambda r: httpx.Response(200, content=big)).pull(None)

    def chunks() -> Any:
        for _ in range(10):  # no Content-Length: counted as it streams
            yield b"y" * 500

    with pytest.raises(FetchError, match="response_too_large"):
        fetcher(env, lambda r: httpx.Response(200, content=chunks())).pull(None)


@pytest.mark.parametrize(
    "body", [b"not json", b"[]", b'{"status": "weird"}', b'{"status": "bundle"}', b"[" * 100_000]
)
def test_bad_responses_are_refused(env: Env, body: bytes) -> None:
    with pytest.raises(FetchError, match="bad_response"):
        fetcher(env, lambda r: resp(200, body)).pull(None)


def test_429_and_503_and_network_errors(env: Env) -> None:
    with pytest.raises(RateLimited) as e:
        fetcher(env, lambda r: httpx.Response(429, headers={"retry-after": "5000"})).pull(None)
    assert e.value.retry_after == fetch_mod.RETRY_AFTER_CAP
    with pytest.raises(RateLimited) as e2:
        fetcher(env, lambda r: httpx.Response(429, headers={"retry-after": "abc"})).pull(None)
    assert e2.value.retry_after == fetch_mod.RETRY_AFTER_CAP
    with pytest.raises(FetchError, match="http_503"):
        fetcher(env, lambda r: httpx.Response(503)).pull(None)

    def boom(req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("secret-host.internal refused", request=req)

    with pytest.raises(FetchError) as e3:
        fetcher(env, boom).pull(None)
    assert "secret-host" not in str(e3.value) and str(e3.value) == "network_error_ConnectError"


def test_deadline_bounds_slow_responses(env: Env, monkeypatch: Any) -> None:
    t = iter(range(0, 1000, 20))
    monkeypatch.setattr(fetch_mod, "_clock", lambda: float(next(t)))

    def chunks() -> Any:
        for _ in range(5):
            yield b" "

    with pytest.raises(FetchError, match="deadline_exceeded"):
        fetcher(env, lambda r: httpx.Response(200, content=chunks())).pull(None)


def test_ack_posts_fixed_fields_and_classifies_results(env: Env) -> None:
    seen: list[dict[str, Any]] = []

    def h(code: int) -> Callable[[httpx.Request], httpx.Response]:
        def f(req: httpx.Request) -> httpx.Response:
            seen.append(json.loads(req.content))
            return resp(code, b"{}")

        return f

    assert fetcher(env, h(200)).ack(5, "failed", "apply_failed") == "done"
    assert seen == [{"seq": 5, "state": "failed", "reason": "apply_failed"}]
    assert fetcher(env, h(409)).ack(5, "applied", "ok") == "done"
    for code in (429, 500, 503):
        assert fetcher(env, h(code)).ack(5, "applied", "ok") == "retry"


def test_client_ignores_env_proxies_and_redirects(env: Env, monkeypatch: Any) -> None:
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalid:3128")
    f = Fetcher(env.cfg)
    c = f._client  # noqa: SLF001
    assert c.follow_redirects is False and c.trust_env is False
    f.close()
