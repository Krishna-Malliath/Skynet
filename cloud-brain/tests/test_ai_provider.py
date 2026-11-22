"""AI provider tests: SSRF controls and strict parsing, via httpx.MockTransport (no network)."""

import json
from typing import Any

import httpx
import pytest
from pydantic import SecretStr

from gateway.ai import provider as prov
from gateway.ai.provider import ENDPOINT, AnthropicProvider, LlmError, build_provider
from gateway.settings import Settings

from conftest import TEST_MFA_KEY, TEST_REDIS_URL, TEST_SECRET

KEY = "synthetic-key-NOT-REAL-0001"


def settings(**over: Any) -> Settings:
    return Settings.model_validate(
        {
            "jwt_secret": TEST_SECRET, "mfa_encryption_key": TEST_MFA_KEY, "env": "dev",
            "database_url": "sqlite://", "redis_url": TEST_REDIS_URL, **over,
        }  # fmt: skip
    )


def ok_body(text: str = '{"rules":[]}', tin: int = 11, tout: int = 7) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": text}],
        "usage": {"input_tokens": tin, "output_tokens": tout},
    }


def make(handler: Any, **over: Any) -> AnthropicProvider:
    return AnthropicProvider(
        SecretStr(KEY), settings(**over), transport=httpx.MockTransport(handler)
    )


def test_success_and_request_shape() -> None:
    seen: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(200, json=ok_body("hello", 5, 3))

    p = make(handler)
    res = p.complete("SYS", "USER", max_tokens=50)
    assert (res.text, res.tokens_in, res.tokens_out) == ("hello", 5, 3)
    req = seen[0]
    assert str(req.url) == ENDPOINT and req.method == "POST"
    assert req.headers["x-api-key"] == KEY  # sent ONLY as a header
    body = json.loads(req.content)
    assert KEY not in req.content.decode()
    assert body["model"] == "claude-sonnet-5-5" and body["max_tokens"] == 50
    assert body["temperature"] <= 0.2
    assert body["system"] == "SYS" and body["messages"] == [{"role": "user", "content": "USER"}]
    assert "tools" not in body and "tool_choice" not in body  # no function calling, ever


def test_key_never_in_repr_or_settings_dump() -> None:
    s = settings(anthropic_api_key=KEY)
    assert KEY not in repr(s) and KEY not in str(s.model_dump())
    p = build_provider(s)
    assert p is not None and p.model == "claude-sonnet-5-5"
    assert build_provider(settings()) is None
    assert settings(anthropic_api_key="  ").anthropic_api_key is None  # blank = unset


@pytest.mark.parametrize(
    "url",
    [
        "http://api.anthropic.com/v1/messages",  # not https
        "https://evil.example/v1/messages",  # not the pinned host
        "https://api.anthropic.com.evil.example/v1/messages",
        "https://user@evil.example/v1/messages",
    ],
)
def test_endpoint_must_be_pinned(url: str) -> None:
    with pytest.raises(ValueError):  # noqa: PT011
        AnthropicProvider(SecretStr(KEY), settings(), endpoint=url)


def test_redirect_is_refused_and_not_followed() -> None:
    hits: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        hits.append(req.url.host)
        return httpx.Response(302, headers={"location": "https://evil.example/steal"})

    with pytest.raises(LlmError) as e:
        make(handler).complete("s", "u", max_tokens=10)
    assert e.value.label == "provider_error" and hits == ["api.anthropic.com"]
    assert KEY not in str(e.value)


def test_compressed_responses_are_refused_and_identity_requested() -> None:
    seen: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(
            200, headers={"content-encoding": "gzip"}, stream=httpx.ByteStream(b"{}")
        )

    with pytest.raises(LlmError) as e:
        make(handler).complete("s", "u", max_tokens=10)
    assert e.value.label == "bad_response"
    assert seen[0].headers["accept-encoding"] == "identity"


def test_declared_size_cap() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"content-length": "999999"}, content=b"{}")

    with pytest.raises(LlmError) as e:
        make(handler, ai_max_response_bytes=1024).complete("s", "u", max_tokens=10)
    assert e.value.label == "response_too_large"


def test_streamed_size_cap_without_content_length() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        def gen() -> Any:
            for _ in range(10):
                yield b"x" * 512

        return httpx.Response(200, content=gen())  # chunked: no content-length

    with pytest.raises(LlmError) as e:
        make(handler, ai_max_response_bytes=1024).complete("s", "u", max_tokens=10)
    assert e.value.label == "response_too_large"


def test_timeout_label() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow " + KEY, request=req)

    with pytest.raises(LlmError) as e:
        make(handler).complete("s", "u", max_tokens=10)
    assert e.value.label == "timeout" and KEY not in repr(e.value)


def test_wall_clock_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    ticks = iter([0.0, 1000.0, 2000.0, 3000.0])
    monkeypatch.setattr(prov, "_clock", lambda: next(ticks))

    def handler(req: httpx.Request) -> httpx.Response:
        def gen() -> Any:
            yield b"{"
            yield b"}"

        return httpx.Response(200, content=gen())

    with pytest.raises(LlmError) as e:
        make(handler).complete("s", "u", max_tokens=10)
    assert e.value.label == "timeout"


def test_network_error_label_has_no_detail() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("boom https://api.anthropic.com " + KEY, request=req)

    with pytest.raises(LlmError) as e:
        make(handler).complete("s", "u", max_tokens=10)
    assert e.value.label == "provider_error" and "boom" not in str(e.value)
    assert e.value.__cause__ is None  # `from None`: the original message is not chained


@pytest.mark.parametrize(
    ("status", "label"), [(429, "provider_rate_limited"), (500, "provider_error"),
                          (401, "provider_error"), (400, "provider_error")]
)  # fmt: skip
def test_error_statuses(status: int, label: str) -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(status, json={"error": {"message": "secret detail " + KEY}})

    with pytest.raises(LlmError) as e:
        make(handler).complete("s", "u", max_tokens=10)
    assert e.value.label == label and "secret" not in str(e.value)


@pytest.mark.parametrize(
    "body",
    [
        b"not json",
        b"[]",
        b"{}",
        json.dumps({"content": [], "usage": {"input_tokens": 1, "output_tokens": 1}}).encode(),
        json.dumps(  # a tool_use block is never expected
            {"content": [{"type": "tool_use", "id": "x", "name": "n", "input": {}}],
             "usage": {"input_tokens": 1, "output_tokens": 1}}
        ).encode(),
        json.dumps({"content": [{"type": "text", "text": "a"}], "usage": {}}).encode(),
        json.dumps(
            {"content": [{"type": "text", "text": "a"}],
             "usage": {"input_tokens": "9", "output_tokens": 1}}
        ).encode(),
        json.dumps(
            {"content": [{"type": "text", "text": "a"}],
             "usage": {"input_tokens": -1, "output_tokens": 1}}
        ).encode(),
        json.dumps(
            {"content": [{"type": "text", "text": 5}],
             "usage": {"input_tokens": 1, "output_tokens": 1}}
        ).encode(),
        b"[" * 100_000,  # deep nesting
    ],
)  # fmt: skip
def test_bad_response_shapes(body: bytes) -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=body)

    with pytest.raises(LlmError) as e:
        make(handler, ai_max_response_bytes=2_097_152).complete("s", "u", max_tokens=10)
    assert e.value.label == "bad_response"
