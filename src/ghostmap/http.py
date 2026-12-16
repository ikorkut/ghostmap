"""The single HTTP client of GhostMap: the ONLY place where requests are sent.

Every request goes through :meth:`ScopeGuard.before_request` first, so the method
allowlist, target allowlist, request budget and rate limit are enforced centrally
here and not in each module.

Safety properties:

* redirects are never followed (``follow_redirects=False``); a redirect target is
  only validated and recorded in :attr:`HttpResult.redirect`,
* proxy and other settings from environment variables are ignored (``trust_env=False``),
  so traffic cannot be routed somewhere else by the environment,
* no automatic retries (``retries=0``). Design decision (İdil): retrying is the
  caller's decision, and every attempt goes through the guard again and uses budget,
* cookies are cleared after every request. Design decision (İdil): observations must
  be independent and the tool must never behave as if it were logged in.
  ``Set-Cookie`` headers are still recorded in :attr:`HttpResult.headers`,
* the response body is limited in size (default 10 MiB); a larger body makes the
  request fail with :class:`ResponseTooLargeError` instead of being truncated.

Design decision (İdil): a failed request (timeout, connection error, body too large)
still counts against the budget. Every attempted request puts load on the target,
and the budget exists to stop uncontrolled automation.
"""

from __future__ import annotations

import types
from dataclasses import dataclass
from typing import Literal

import httpx

from ghostmap.scope import RedirectCheck, ScopeGuard, check_redirect

DEFAULT_CONNECT_TIMEOUT_SECONDS = 3.0
DEFAULT_READ_TIMEOUT_SECONDS = 10.0
DEFAULT_MAX_BODY_BYTES = 10 * 1024 * 1024  # 10 MiB
USER_AGENT = "GhostMap/0.1 (Operation Phantom training challenge)"

# Status codes whose Location header means "go somewhere else".
# 304 Not Modified is a 3xx code but not a redirect, so it is not listed.
REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})

FailureKind = Literal["timeout", "connection_error", "invalid_response", "too_large"]


class RequestFailedError(Exception):
    """The request was attempted but produced no usable response.

    Raised for timeouts, connection errors and bodies that cannot be decompressed (``cause`` is
    the original ``httpx.RequestError``). In the report these will map to the
    ``inconclusive`` status: the check could not be completed, so nothing can be
    said about the target either way.
    """

    def __init__(self, method: str, url: str, message: str, cause: Exception | None = None) -> None:
        super().__init__(f"{method} {url} failed: {message}")
        self.method = method
        self.url = url
        self.cause = cause

    @property
    def kind(self) -> FailureKind:
        if isinstance(self.cause, httpx.TimeoutException):
            return "timeout"
        if isinstance(self.cause, httpx.DecodingError):
            return "invalid_response"
        return "connection_error"


class ResponseTooLargeError(RequestFailedError):
    """The response body was larger than the configured limit.

    Reading stops as soon as the limit is passed; the body is not truncated or kept.
    The size is counted after decompression, so a small compressed body that expands
    into a huge one is caught too.
    """

    def __init__(self, method: str, url: str, limit_bytes: int) -> None:
        super().__init__(method, url, f"response body is larger than the limit of {limit_bytes} bytes")
        self.limit_bytes = limit_bytes

    @property
    def kind(self) -> FailureKind:
        return "too_large"


@dataclass(frozen=True)
class HttpResult:
    """What was observed for one request.

    ``headers`` is a list of (name, value) pairs so repeated headers such as
    ``Set-Cookie`` are kept. Header names are lower-case.
    """

    method: str
    url: str
    status_code: int
    headers: list[tuple[str, str]]
    body: bytes
    elapsed_seconds: float
    redirect: RedirectCheck | None = None

    def header(self, name: str) -> str | None:
        """Return the first value of header ``name`` (case-insensitive), or None."""
        wanted = name.lower()
        for key, value in self.headers:
            if key == wanted:
                return value
        return None

    def header_values(self, name: str) -> list[str]:
        """Return every value of header ``name`` (case-insensitive)."""
        wanted = name.lower()
        return [value for key, value in self.headers if key == wanted]


def _require_positive(name: str, value: float) -> None:
    if isinstance(value, bool) or value <= 0:
        raise ValueError(f"{name} must be positive, got {value!r}")


class GhostMapClient:
    """Wrapper around one ``httpx.Client`` that enforces the scope rules."""

    def __init__(
        self,
        guard: ScopeGuard | None = None,
        connect_timeout: float = DEFAULT_CONNECT_TIMEOUT_SECONDS,
        read_timeout: float = DEFAULT_READ_TIMEOUT_SECONDS,
        max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
    ) -> None:
        _require_positive("connect_timeout", connect_timeout)
        _require_positive("read_timeout", read_timeout)
        _require_positive("max_body_bytes", max_body_bytes)

        self.guard = guard if guard is not None else ScopeGuard()
        self.connect_timeout = connect_timeout
        self.read_timeout = read_timeout
        self.max_body_bytes = max_body_bytes
        self._client = httpx.Client(
            transport=httpx.HTTPTransport(retries=0),
            follow_redirects=False,
            trust_env=False,
            # "write" is how long sending the request may take, "pool" how long to wait
            # for a free connection; they follow the read and connect limits.
            timeout=httpx.Timeout(connect=connect_timeout, read=read_timeout, write=read_timeout, pool=connect_timeout),
            headers={"User-Agent": USER_AGENT},
        )

    @property
    def follow_redirects(self) -> bool:
        return self._client.follow_redirects

    @property
    def timeout(self) -> httpx.Timeout:
        return self._client.timeout

    def get(self, url: str) -> HttpResult:
        return self.request("GET", url)

    def head(self, url: str) -> HttpResult:
        return self.request("HEAD", url)

    def request(self, method: str, url: str) -> HttpResult:
        """Send one request after the scope checks. Never retries.

        Raises the scope errors from :mod:`ghostmap.scope` before anything is sent,
        :class:`RequestFailedError` if the request was sent but failed, and
        :class:`ResponseTooLargeError` if the body is over the size limit.
        """
        method = self.guard.before_request(method, url)
        try:
            with self._client.stream(method, url) as response:
                body = self._read_body(method, url, response)
        except httpx.RequestError as error:
            raise RequestFailedError(method, url, f"{type(error).__name__}: {error}", cause=error) from error
        finally:
            self._client.cookies.clear()

        return HttpResult(
            method=method,
            url=url,
            status_code=response.status_code,
            headers=[(key.lower(), value) for key, value in response.headers.multi_items()],
            body=body,
            elapsed_seconds=response.elapsed.total_seconds(),
            redirect=_redirect_of(url, response),
        )

    def _read_body(self, method: str, url: str, response: httpx.Response) -> bytes:
        """Read the body chunk by chunk and stop as soon as it passes the size limit."""
        chunks: list[bytes] = []
        size = 0
        for chunk in response.iter_bytes():
            size += len(chunk)
            if size > self.max_body_bytes:
                raise ResponseTooLargeError(method, url, self.max_body_bytes)
            chunks.append(chunk)
        return b"".join(chunks)

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> GhostMapClient:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: types.TracebackType | None,
    ) -> None:
        self.close()


def _redirect_of(url: str, response: httpx.Response) -> RedirectCheck | None:
    """Validate the redirect target of ``response``, if it is a redirect. Never follows it."""
    if response.status_code not in REDIRECT_STATUS_CODES:
        return None
    return check_redirect(url, response.headers.get("location", ""))
