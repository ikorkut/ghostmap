"""Scope guard (R1): target allowlist, redirect validation, request budget and rate limit.

Every outgoing request must pass through :class:`ScopeGuard.before_request` before it is
sent. The guard checks, in this order:

1. the HTTP method is GET or HEAD,
2. the URL points at the local Juice Shop (``http://127.0.0.1:3000`` or ``http://localhost:3000``),
3. the request budget is not exhausted,
4. enough time has passed since the previous request (rate limit).

Checks 1 and 2 run first so that a rejected request never uses budget or waits.

Design decision (İdil): only the two exact host spellings ``127.0.0.1`` and ``localhost``
are accepted. Equivalent spellings of the same machine, such as ``127.1``, ``[::1]`` or
``localhost.`` (trailing dot), are rejected on purpose. A narrow allowlist of two known
spellings is safer and easier to prove correct than trying to recognise every
equivalent form of the loopback address.

Design decision (İdil): the GET/HEAD method check lives here, not in ``http.py``.
Scope answers not only "where may I send requests?" but also "what may I do there?".
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

ALLOWED_SCHEME = "http"
ALLOWED_HOSTS = frozenset({"127.0.0.1", "localhost"})
ALLOWED_PORT = 3000
ALLOWED_METHODS = frozenset({"GET", "HEAD"})

DEFAULT_REQUEST_BUDGET = 150
DEFAULT_DELAY_SECONDS = 0.2


class ScopeError(Exception):
    """Base class for every error raised by the scope guard."""


class OutOfScopeError(ScopeError):
    """The URL is not the allowed local target."""


class MethodNotAllowedError(ScopeError):
    """The HTTP method is not GET or HEAD."""


class BudgetExhaustedError(ScopeError):
    """The run has already used its whole request budget."""


def _has_unsafe_characters(url: str) -> bool:
    """Return True if the URL contains whitespace, control characters or a backslash.

    Different URL parsers disagree on how to read these characters, so a URL that
    contains them could look in-scope to us but be sent somewhere else.
    """
    return any(char <= " " or char == "\x7f" or char == "\\" for char in url)


def check_url(url: str) -> None:
    """Raise :class:`OutOfScopeError` unless ``url`` is exactly the allowed target.

    Only ``http://127.0.0.1:3000/...`` and ``http://localhost:3000/...`` are accepted.
    The port must be written explicitly, and user info (``user@host``) is rejected.
    """
    if not url:
        raise OutOfScopeError("empty URL")
    if _has_unsafe_characters(url):
        raise OutOfScopeError(f"URL contains whitespace, control characters or a backslash: {url!r}")

    try:
        parts = urlsplit(url)
    except ValueError as error:
        raise OutOfScopeError(f"URL cannot be parsed: {url!r}: {error}") from error

    if parts.scheme.lower() != ALLOWED_SCHEME:
        raise OutOfScopeError(f"scheme {parts.scheme!r} is not allowed: {url!r}")
    if parts.username is not None or parts.password is not None:
        raise OutOfScopeError(f"URL must not contain user info: {url!r}")
    if parts.hostname not in ALLOWED_HOSTS:
        raise OutOfScopeError(f"host {parts.hostname!r} is not allowed: {url!r}")

    try:
        port = parts.port
    except ValueError as error:
        raise OutOfScopeError(f"invalid port in URL {url!r}: {error}") from error
    if port != ALLOWED_PORT:
        raise OutOfScopeError(f"port {port!r} is not allowed (expected {ALLOWED_PORT}): {url!r}")


def is_in_scope(url: str) -> bool:
    """Return True if ``url`` passes :func:`check_url`."""
    try:
        check_url(url)
    except OutOfScopeError:
        return False
    return True


def check_method(method: str) -> str:
    """Return the upper-case method, or raise :class:`MethodNotAllowedError`."""
    normalized = method.upper()
    if normalized not in ALLOWED_METHODS:
        raise MethodNotAllowedError(f"method {method!r} is not allowed; only GET and HEAD")
    return normalized


@dataclass(frozen=True)
class RedirectCheck:
    """Result of validating a redirect. It is recorded whether or not it is in scope."""

    source_url: str
    location: str
    target_url: str
    in_scope: bool
    reason: str | None = None


def check_redirect(source_url: str, location: str) -> RedirectCheck:
    """Validate a redirect ``Location`` header received from ``source_url``.

    Relative locations are resolved against ``source_url``. This function never
    follows the redirect; it only reports whether the target is in scope so the
    caller can record it.
    """
    if not location.strip():
        return RedirectCheck(source_url, location, "", in_scope=False, reason="empty Location header")

    try:
        target_url = urljoin(source_url, location)
    except ValueError as error:
        return RedirectCheck(source_url, location, "", in_scope=False, reason=f"Location cannot be parsed: {error}")
    try:
        check_url(target_url)
    except OutOfScopeError as error:
        return RedirectCheck(source_url, location, target_url, in_scope=False, reason=str(error))
    return RedirectCheck(source_url, location, target_url, in_scope=True)


class RequestBudget:
    """Counts requests and refuses more than ``limit`` in one run."""

    def __init__(self, limit: int = DEFAULT_REQUEST_BUDGET) -> None:
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise ValueError(f"request budget must be a positive integer, got {limit!r}")
        self.limit = limit
        self.used = 0

    @property
    def remaining(self) -> int:
        return self.limit - self.used

    def consume(self) -> None:
        """Use one request from the budget, or raise :class:`BudgetExhaustedError`."""
        if self.used >= self.limit:
            raise BudgetExhaustedError(f"request budget of {self.limit} is exhausted")
        self.used += 1


class RateLimiter:
    """Makes sure at least ``delay`` seconds pass between two requests.

    ``clock`` and ``sleep`` can be replaced in tests so no real time passes.
    """

    def __init__(
        self,
        delay: float = DEFAULT_DELAY_SECONDS,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if delay < 0:
            raise ValueError(f"delay must not be negative, got {delay!r}")
        self.delay = delay
        self._clock = clock
        self._sleep = sleep
        self._last_request_at: float | None = None

    def wait(self) -> None:
        """Sleep if the previous request was less than ``delay`` seconds ago."""
        if self._last_request_at is not None:
            elapsed = self._clock() - self._last_request_at
            if elapsed < self.delay:
                self._sleep(self.delay - elapsed)
        self._last_request_at = self._clock()


class ScopeGuard:
    """Single entry point that runs every scope check before a request is sent."""

    def __init__(self, budget: RequestBudget | None = None, rate_limiter: RateLimiter | None = None) -> None:
        self.budget = budget if budget is not None else RequestBudget()
        self.rate_limiter = rate_limiter if rate_limiter is not None else RateLimiter()

    def before_request(self, method: str, url: str) -> str:
        """Validate a request and wait for the rate limit. Returns the upper-case method.

        Raises :class:`MethodNotAllowedError`, :class:`OutOfScopeError` or
        :class:`BudgetExhaustedError`. A rejected request uses no budget.
        """
        normalized_method = check_method(method)
        check_url(url)
        self.budget.consume()
        self.rate_limiter.wait()
        return normalized_method
