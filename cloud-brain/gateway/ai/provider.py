"""The LLM boundary: one tiny Protocol and the only outbound HTTP of the AI rule writer.

The model gets NO tools, NO function calling and fetches NO URLs: the request is a single
system + user text and the answer is text. SSRF controls (same style as gateway/intel/fetch.py):
https only and the host pinned to api.anthropic.com (checked at construction AND on the response),
redirects are never followed (any 3xx is a failure), env proxies are ignored, timeouts are
bounded, the body is capped WHILE STREAMING and a wall-clock deadline bounds slow-drip answers.
Errors are fixed labels (see models.AI_ERRORS): never headers, URLs, request or response bodies.
Nothing in this module logs.
"""

import json
import time
from dataclasses import dataclass
from typing import Any, Protocol
from urllib.parse import urlsplit

import httpx
from pydantic import SecretStr

from gateway.settings import Settings

PINNED_HOST = "api.anthropic.com"
ENDPOINT = f"https://{PINNED_HOST}/v1/messages"
API_VERSION = "2023-06-01"
TEMPERATURE = 0.1
_clock = time.monotonic  # patched in tests


class LlmError(Exception):
    """`label` is one of models.AI_ERRORS; the message is never anything else."""

    def __init__(self, label: str) -> None:
        super().__init__(label)
        self.label = label


@dataclass(frozen=True)
class LlmResult:
    text: str
    tokens_in: int
    tokens_out: int


class LlmProvider(Protocol):
    model: str

    def complete(self, system: str, user: str, *, max_tokens: int) -> LlmResult:
        """One non-streaming completion. Raises LlmError (fixed label) on any failure."""
        ...


class AnthropicProvider:
    def __init__(
        self,
        api_key: SecretStr,
        settings: Settings,
        transport: httpx.BaseTransport | None = None,
        endpoint: str = ENDPOINT,
    ) -> None:
        target = urlsplit(endpoint)
        if target.scheme != "https" or target.hostname != PINNED_HOST:
            raise ValueError("AI provider endpoint must be https://api.anthropic.com")
        self._key = api_key  # SecretStr: never in repr/logs
        self._endpoint = endpoint
        self._transport = transport
        self._timeout = float(settings.ai_http_timeout_seconds)
        self._deadline = float(settings.ai_run_deadline_seconds)
        self._cap = settings.ai_max_response_bytes
        self.model = settings.ai_model

    def complete(self, system: str, user: str, *, max_tokens: int) -> LlmResult:
        payload = json.dumps(
            {
                "model": self.model, "max_tokens": max_tokens, "temperature": TEMPERATURE,
                "system": system, "messages": [{"role": "user", "content": user}],
            }  # no "tools", no "tool_choice": the model can only answer with text
        ).encode()  # fmt: skip
        headers = {
            "x-api-key": self._key.get_secret_value(),
            "anthropic-version": API_VERSION,
            "content-type": "application/json",
            "accept-encoding": "identity",  # no compressed bodies: the size cap counts real bytes
            "user-agent": "skynet-ai/0.1",
        }
        deadline = _clock() + self._deadline
        chunks: list[bytes] = []
        size = 0
        try:
            with httpx.Client(
                timeout=httpx.Timeout(min(self._timeout, self._deadline), connect=10.0),
                follow_redirects=False,
                trust_env=False,
                transport=self._transport,
            ) as client, client.stream(
                "POST", self._endpoint, content=payload, headers=headers
            ) as r:
                if r.url.scheme != "https" or r.url.host != PINNED_HOST:
                    raise LlmError("provider_error")
                if r.is_redirect or 300 <= r.status_code < 400:
                    raise LlmError("provider_error")
                if r.status_code == 429:
                    raise LlmError("provider_rate_limited")
                if r.status_code != 200:
                    raise LlmError("provider_error")
                if r.headers.get("content-encoding", "identity").lower() != "identity":
                    raise LlmError("bad_response")
                declared = r.headers.get("content-length", "")
                if declared.isdigit() and int(declared) > self._cap:
                    raise LlmError("response_too_large")
                for chunk in r.iter_bytes():
                    if len(chunk) > self._cap - size:  # checked BEFORE accumulating
                        raise LlmError("response_too_large")
                    if _clock() > deadline:
                        raise LlmError("timeout")
                    size += len(chunk)
                    chunks.append(chunk)
        except httpx.TimeoutException:
            raise LlmError("timeout") from None
        except httpx.HTTPError:  # never str(exc): it can embed the request URL
            raise LlmError("provider_error") from None
        return _parse(b"".join(chunks))


def _parse(raw: bytes) -> LlmResult:
    """Strict: exactly the fields we use, right types; anything else is a bad response."""
    try:
        obj: Any = json.loads(raw)
        blocks = obj["content"]
        usage = obj["usage"]
        tin, tout = usage["input_tokens"], usage["output_tokens"]
        if not (isinstance(blocks, list) and blocks and isinstance(usage, dict)):
            raise ValueError
        if any(not isinstance(b, dict) or b.get("type") != "text" for b in blocks):
            raise ValueError  # a tool_use (or any other) block is never expected
        text = "".join(b["text"] for b in blocks)
        ok = (
            isinstance(text, str)
            and type(tin) is int and type(tout) is int and tin >= 0 and tout >= 0
        )
        if not ok:
            raise ValueError
    except (ValueError, KeyError, TypeError, RecursionError):
        raise LlmError("bad_response") from None
    return LlmResult(text, tin, tout)


def build_provider(settings: Settings) -> LlmProvider | None:
    """None when no key is configured: the feature then answers 503 and the app still boots."""
    if settings.anthropic_api_key is None:
        return None
    return AnthropicProvider(settings.anthropic_api_key, settings)
