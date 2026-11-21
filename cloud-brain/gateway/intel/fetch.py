"""The only outbound HTTP in the ingestion job. SSRF controls: the URL is a hard-coded Feed
constant (https only, host re-checked on the response), redirects are never followed (any 3xx is
a failure, so a poisoned redirect cannot reach another host), env proxies are ignored, timeouts
are bounded, the body is capped WHILE STREAMING (decompressed bytes) and a total wall-clock
deadline bounds slow-drip responses. Error messages are fixed labels: never headers,
URLs-with-keys or response bodies.
"""

import time
from datetime import datetime
from urllib.parse import urlsplit

import httpx

from gateway.intel.feeds import Feed
from gateway.settings import Settings

RETRY_AFTER_CAP = 30.0  # seconds: the longest Retry-After we are willing to wait
_clock = time.monotonic  # patched in tests


class FetchError(Exception):
    """Message is a short, fixed, safe label (stored in intel_sources.last_error)."""


class RateLimited(FetchError):
    """HTTP 429. `retry_after` is the (capped) wait the server asked for."""

    def __init__(self, retry_after: float) -> None:
        super().__init__("rate_limited")
        self.retry_after = retry_after


def make_client(settings: Settings, transport: httpx.BaseTransport | None = None) -> httpx.Client:
    t = float(settings.intel_http_timeout_seconds)
    return httpx.Client(
        timeout=httpx.Timeout(t, connect=min(t, 10.0)),
        follow_redirects=False,
        trust_env=False,
        transport=transport,
        headers={"User-Agent": "skynet-intel/0.1", "Accept-Encoding": "gzip"},
    )


def fetch(
    client: httpx.Client, feed: Feed, settings: Settings, page: int, now: datetime
) -> bytes:
    target = urlsplit(feed.url)
    if target.scheme != "https" or not target.hostname:
        raise FetchError("feed url is not https")
    cap = settings.intel_max_response_bytes
    deadline = _clock() + settings.intel_fetch_deadline_seconds
    try:
        with client.stream(
            "GET", feed.url, params=feed.params(page, now), headers=feed.headers(settings)
        ) as r:
            if r.url.scheme != "https" or r.url.host != target.hostname:
                raise FetchError("unexpected host")
            if r.is_redirect or 300 <= r.status_code < 400:
                raise FetchError("redirect refused")
            if r.status_code == 429:
                ra = r.headers.get("retry-after", "")
                wait = float(ra) if ra.isascii() and ra.isdigit() else RETRY_AFTER_CAP
                raise RateLimited(min(wait, RETRY_AFTER_CAP))
            if r.status_code != 200:
                raise FetchError(f"HTTP {r.status_code}")
            declared = r.headers.get("content-length", "")
            if declared.isdigit() and int(declared) > cap:
                raise FetchError("response too large")
            chunks: list[bytes] = []
            size = 0
            for chunk in r.iter_bytes():
                if len(chunk) > cap - size:  # checked BEFORE accumulating
                    raise FetchError("response too large")
                if _clock() > deadline:
                    raise FetchError("deadline exceeded")
                size += len(chunk)
                chunks.append(chunk)
    except httpx.TimeoutException:
        raise FetchError("timeout") from None
    except httpx.HTTPError as exc:  # never str(exc): it can embed the request URL
        raise FetchError(f"network error ({type(exc).__name__})") from None
    return b"".join(chunks)
