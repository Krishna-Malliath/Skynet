"""The only outbound HTTP of the agent (cloud-brain fetch.py style SSRF controls): https only
(loopback http only with the dev flag), host AND port pinned on every response, redirects never
followed, env proxies ignored, bounded timeouts and a wall-clock deadline, body capped WHILE
STREAMING on the RAW bytes (a Content-Encoding other than identity is refused, so there is no
decompression bomb). Errors are fixed labels: never headers, URLs, keys or bodies."""

import hashlib
import json
import time
from dataclasses import dataclass
from typing import Any, Literal

import httpx

from guard_post.config import Config

RETRY_AFTER_CAP = 300.0  # seconds: the longest Retry-After the agent honours
DEADLINE = 30.0  # total wall clock for one request
ACK_MAX_RESPONSE = 4096
VERSION = "0.0.1"
_clock = time.monotonic  # patched in tests
_ACK_RETRY = frozenset({"http_401", "http_403", "http_408", "http_425"})


class FetchError(Exception):
    """Message is a short, fixed, safe label."""


class RateLimited(FetchError):
    def __init__(self, retry_after: float) -> None:
        super().__init__("rate_limited")
        self.retry_after = retry_after


@dataclass(frozen=True)
class Pulled:
    status: Literal["bundle", "unchanged", "none", "expired"]
    seq: int | None
    bundle: dict[str, Any] | None
    signature: str | None
    bundle_sha256: str | None
    raw_sha256: str  # of the response body (identifies "the same rejected response")


class Fetcher:
    def __init__(self, cfg: Config, transport: httpx.BaseTransport | None = None) -> None:
        self._cfg = cfg
        self.server_date = ""  # Date header of the last response (clock-skew hint)
        self._client = httpx.Client(
            timeout=httpx.Timeout(cfg.http_timeout, connect=min(cfg.http_timeout, 10.0)),
            follow_redirects=False,
            trust_env=False,
            transport=transport,
            headers={
                "User-Agent": f"skynet-guard-post/{VERSION}",
                "Accept-Encoding": "identity",
                "X-SKYNET-Sensor-Key": cfg.sensor_key,  # exactly what gateway/sensor.py reads
            },
        )

    def close(self) -> None:
        self._client.close()

    def _request(
        self, method: str, path: str, cap: int, *, params: dict[str, int] | None = None,
        body: dict[str, Any] | None = None,
    ) -> bytes:  # fmt: skip
        c = self._cfg
        deadline = _clock() + DEADLINE
        try:
            with self._client.stream(
                method, c.base_url + path, params=params, json=body
            ) as r:
                if (r.url.scheme == "https") != c.secure or r.url.host != c.host or (
                    (r.url.port or (443 if c.secure else 80)) != c.port
                ):
                    raise FetchError("unexpected_host")
                self.server_date = r.headers.get("date", "")[:64]
                if r.is_redirect or 300 <= r.status_code < 400:
                    raise FetchError("redirect_refused")
                if r.headers.get("content-encoding", "identity").strip().lower() not in (
                    "", "identity"
                ):  # fmt: skip
                    raise FetchError("encoding_refused")
                if r.status_code == 429:
                    ra = r.headers.get("retry-after", "")
                    wait = float(ra) if ra.isascii() and ra.isdigit() else RETRY_AFTER_CAP
                    raise RateLimited(min(wait, RETRY_AFTER_CAP))
                if r.status_code != 200:
                    raise FetchError(f"http_{r.status_code}")
                declared = r.headers.get("content-length", "")
                if declared.isdigit() and int(declared) > cap:
                    raise FetchError("response_too_large")
                chunks: list[bytes] = []
                size = 0
                for chunk in r.iter_raw():
                    if len(chunk) > cap - size:  # checked BEFORE accumulating
                        raise FetchError("response_too_large")
                    if _clock() > deadline:
                        raise FetchError("deadline_exceeded")
                    size += len(chunk)
                    chunks.append(chunk)
        except httpx.TimeoutException:
            raise FetchError("timeout") from None
        except httpx.HTTPError as exc:  # never str(exc): it can embed the request URL
            raise FetchError(f"network_error_{type(exc).__name__}") from None
        return b"".join(chunks)

    def post(self, path: str, body: dict[str, Any], cap: int = 65_536) -> bytes:
        """POST JSON through the same hardened path (telemetry); FetchError http_NNN if not 200."""
        return self._request("POST", path, cap, body=body)

    def pull(self, have_seq: int | None) -> Pulled:
        params = {"have_seq": have_seq} if have_seq is not None else None
        raw = self._request(
            "GET", "/sensor/deploy/current", self._cfg.max_response_bytes, params=params
        )
        try:
            d = json.loads(raw)
            status, seq = d["status"], d.get("seq")
            bundle, sig, sha = d.get("bundle"), d.get("signature"), d.get("bundle_sha256")
        except (ValueError, RecursionError, KeyError, TypeError, AttributeError):
            raise FetchError("bad_response") from None
        ok = (
            status in ("bundle", "unchanged", "none", "expired")
            and (seq is None or (isinstance(seq, int) and not isinstance(seq, bool)))
            and (bundle is None or isinstance(bundle, dict))
            and all(x is None or isinstance(x, str) for x in (sig, sha))
        )
        if not ok or (status == "bundle" and not (bundle and sig and seq is not None)):
            raise FetchError("bad_response")
        return Pulled(status, seq, bundle, sig, sha, hashlib.sha256(raw).hexdigest())

    def ack(self, seq: int, state: str, reason: str) -> Literal["done", "retry"]:
        """POST an ack. 'retry': network error, 429 or 5xx. 'done': accepted, or a final 4xx
        (unknown/duplicate/conflicting: repeating it can never change the answer)."""
        try:
            self._request(
                "POST", "/sensor/deploy/ack", ACK_MAX_RESPONSE,
                body={"seq": seq, "state": state, "reason": reason},
            )  # fmt: skip
        except RateLimited:
            return "retry"
        except FetchError as e:
            label = str(e)
            final = label.startswith("http_4") and label not in _ACK_RETRY
            return "done" if final else "retry"
        return "done"
