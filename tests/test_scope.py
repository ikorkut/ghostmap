"""Tests for ghostmap.scope. No network access: only URL parsing and fake clocks."""

import pytest

from ghostmap.scope import (
    DEFAULT_DELAY_SECONDS,
    DEFAULT_REQUEST_BUDGET,
    BudgetExhaustedError,
    MethodNotAllowedError,
    OutOfScopeError,
    RateLimiter,
    RequestBudget,
    ScopeGuard,
    check_method,
    check_redirect,
    check_url,
    is_in_scope,
)

BASE = "http://127.0.0.1:3000"


class FakeClock:
    """Replaces time.monotonic and time.sleep; sleeping just moves the clock forward."""

    def __init__(self) -> None:
        self.now = 1000.0
        self.sleeps: list[float] = []

    def clock(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


def make_limiter(delay: float = 0.2) -> tuple[RateLimiter, FakeClock]:
    fake = FakeClock()
    return RateLimiter(delay=delay, clock=fake.clock, sleep=fake.sleep), fake


# --- check_url: positive -----------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:3000",
        "http://127.0.0.1:3000/",
        "http://localhost:3000/rest/products/search?q=apple",
        "http://LOCALHOST:3000/main.js",
        "HTTP://127.0.0.1:3000/#/login",
    ],
)
def test_check_url_accepts_local_target(url: str) -> None:
    check_url(url)
    assert is_in_scope(url)


# --- check_url: negative / out of scope --------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "",
        "/api/Users",
        "https://127.0.0.1:3000/",
        "ftp://127.0.0.1:3000/",
        "http://127.0.0.1/",
        "http://127.0.0.1:80/",
        "http://127.0.0.1:3001/",
        "http://127.0.0.2:3000/",
        "http://0.0.0.0:3000/",
        "http://127.1:3000/",
        "http://[::1]:3000/",
        "http://localhost.:3000/",
        "http://localhost.evil.com:3000/",
        "http://127.0.0.1.nip.io:3000/",
        "http://evil.com:3000/",
        "https://demo.owasp-juice.shop/",
    ],
)
def test_check_url_rejects_other_targets(url: str) -> None:
    with pytest.raises(OutOfScopeError):
        check_url(url)
    assert not is_in_scope(url)


@pytest.mark.parametrize(
    "url",
    [
        "http://user@127.0.0.1:3000/",
        "http://user:pass@localhost:3000/",
        "http://127.0.0.1:3000@evil.com/",
        "http://127.0.0.1:3000\\@evil.com/",
        "http://127.0.0.1:3000/ path",
        "http://127.0.0.1:3000/\npath",
        "http://127.0.0.1:3000/\tpath",
    ],
)
def test_check_url_rejects_parser_tricks(url: str) -> None:
    with pytest.raises(OutOfScopeError):
        check_url(url)


@pytest.mark.parametrize("url", ["http://127.0.0.1:abc/", "http://127.0.0.1:99999/"])
def test_check_url_rejects_invalid_port(url: str) -> None:
    with pytest.raises(OutOfScopeError, match="invalid port"):
        check_url(url)


# --- check_method --------------------------------------------------------------


@pytest.mark.parametrize(("method", "expected"), [("GET", "GET"), ("HEAD", "HEAD"), ("get", "GET"), ("Head", "HEAD")])
def test_check_method_accepts_get_and_head(method: str, expected: str) -> None:
    assert check_method(method) == expected


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT", ""])
def test_check_method_rejects_everything_else(method: str) -> None:
    with pytest.raises(MethodNotAllowedError):
        check_method(method)


# --- check_redirect ------------------------------------------------------------


@pytest.mark.parametrize(
    ("location", "expected_target"),
    [
        ("/login", f"{BASE}/login"),
        ("other", f"{BASE}/a/other"),
        (f"{BASE}/rest/admin", f"{BASE}/rest/admin"),
        ("http://localhost:3000/x", "http://localhost:3000/x"),
    ],
)
def test_check_redirect_in_scope(location: str, expected_target: str) -> None:
    result = check_redirect(f"{BASE}/a/b", location)
    assert result.in_scope
    assert result.target_url == expected_target
    assert result.reason is None


@pytest.mark.parametrize(
    "location",
    [
        "https://evil.com/",
        "//evil.com/path",
        "https://127.0.0.1:3000/",
        "http://127.0.0.1:8080/",
        "http://127.0.0.1:3000@evil.com/",
    ],
)
def test_check_redirect_out_of_scope_is_recorded_not_raised(location: str) -> None:
    result = check_redirect(f"{BASE}/a", location)
    assert not result.in_scope
    assert result.source_url == f"{BASE}/a"
    assert result.location == location
    assert result.reason


def test_check_redirect_protocol_relative_is_out_of_scope() -> None:
    # "//evil.com/x" keeps our scheme (http) but switches the host to evil.com.
    result = check_redirect(f"{BASE}/rest/products", "//evil.com/x")
    assert not result.in_scope
    assert result.target_url == "http://evil.com/x"
    assert result.reason is not None and "evil.com" in result.reason


def test_check_redirect_relative_path_resolves_against_current_url() -> None:
    # "/rest/x" is an absolute path on the same host, so it stays on 127.0.0.1:3000.
    result = check_redirect(f"{BASE}/rest/products/search?q=a", "/rest/x")
    assert result.in_scope
    assert result.target_url == f"{BASE}/rest/x"
    assert result.reason is None


@pytest.mark.parametrize("location", ["", "   "])
def test_check_redirect_empty_location(location: str) -> None:
    result = check_redirect(f"{BASE}/a", location)
    assert not result.in_scope
    assert result.reason == "empty Location header"


# --- RequestBudget -------------------------------------------------------------


def test_budget_default_limit() -> None:
    assert RequestBudget().limit == DEFAULT_REQUEST_BUDGET == 150


def test_budget_allows_exactly_limit_requests() -> None:
    budget = RequestBudget(limit=3)
    for expected_remaining in (2, 1, 0):
        budget.consume()
        assert budget.remaining == expected_remaining
    with pytest.raises(BudgetExhaustedError):
        budget.consume()


def test_budget_stays_exhausted_on_repeated_calls() -> None:
    budget = RequestBudget(limit=1)
    budget.consume()
    for _ in range(3):
        with pytest.raises(BudgetExhaustedError):
            budget.consume()
    assert budget.used == 1


@pytest.mark.parametrize("limit", [0, -1, 1.5, True, "10"])
def test_budget_rejects_invalid_limit(limit: object) -> None:
    with pytest.raises(ValueError):
        RequestBudget(limit=limit)  # type: ignore[arg-type]


# --- RateLimiter ---------------------------------------------------------------


def test_rate_limiter_default_delay() -> None:
    assert RateLimiter().delay == DEFAULT_DELAY_SECONDS == 0.2


def test_rate_limiter_first_request_does_not_wait() -> None:
    limiter, fake = make_limiter()
    limiter.wait()
    assert fake.sleeps == []


def test_rate_limiter_back_to_back_requests_wait_full_delay() -> None:
    limiter, fake = make_limiter(delay=0.2)
    limiter.wait()
    limiter.wait()
    assert fake.sleeps == [pytest.approx(0.2)]


def test_rate_limiter_waits_only_the_remaining_time() -> None:
    limiter, fake = make_limiter(delay=0.2)
    limiter.wait()
    fake.now += 0.15
    limiter.wait()
    assert fake.sleeps == [pytest.approx(0.05)]


def test_rate_limiter_no_wait_when_enough_time_passed() -> None:
    limiter, fake = make_limiter(delay=0.2)
    limiter.wait()
    fake.now += 1.0
    limiter.wait()
    assert fake.sleeps == []


def test_rate_limiter_zero_delay_never_sleeps() -> None:
    limiter, fake = make_limiter(delay=0)
    for _ in range(5):
        limiter.wait()
    assert fake.sleeps == []


def test_rate_limiter_rejects_negative_delay() -> None:
    with pytest.raises(ValueError):
        RateLimiter(delay=-0.1)


# --- ScopeGuard ----------------------------------------------------------------


def make_guard(limit: int = 5) -> tuple[ScopeGuard, FakeClock]:
    limiter, fake = make_limiter(delay=0.2)
    return ScopeGuard(budget=RequestBudget(limit=limit), rate_limiter=limiter), fake


def test_guard_allows_valid_request_and_uses_budget() -> None:
    guard, fake = make_guard()
    assert guard.before_request("get", f"{BASE}/api/Products") == "GET"
    assert guard.before_request("HEAD", f"{BASE}/main.js") == "HEAD"
    assert guard.budget.used == 2
    assert fake.sleeps == [pytest.approx(0.2)]


def test_guard_out_of_scope_uses_no_budget_and_no_wait() -> None:
    guard, fake = make_guard()
    with pytest.raises(OutOfScopeError):
        guard.before_request("GET", "http://evil.com:3000/")
    assert guard.budget.used == 0
    assert fake.sleeps == []


def test_guard_disallowed_method_uses_no_budget() -> None:
    guard, _ = make_guard()
    with pytest.raises(MethodNotAllowedError):
        guard.before_request("POST", f"{BASE}/rest/user/login")
    assert guard.budget.used == 0


def test_guard_stops_when_budget_exhausted() -> None:
    guard, _ = make_guard(limit=2)
    guard.before_request("GET", f"{BASE}/a")
    guard.before_request("GET", f"{BASE}/b")
    with pytest.raises(BudgetExhaustedError):
        guard.before_request("GET", f"{BASE}/c")


def test_guard_uses_defaults_when_not_given() -> None:
    guard = ScopeGuard()
    assert guard.budget.limit == 150
    assert guard.rate_limiter.delay == 0.2


@pytest.mark.parametrize("value", ["http://[", "//[x"])
def test_unparseable_url_is_rejected_without_crashing(value: str) -> None:
    assert not is_in_scope(value)
    redirect = check_redirect("http://127.0.0.1:3000/a", value)
    assert not redirect.in_scope
    assert "cannot be parsed" in redirect.reason
