"""Tests for ghostmap.http. Every request is mocked with respx; no real network access.

respx is used with its default settings, so any request that does not match a
mocked route raises an error instead of reaching the network.
"""

import gzip

import httpx
import pytest
import respx

from ghostmap.http import (
    DEFAULT_MAX_BODY_BYTES,
    USER_AGENT,
    GhostMapClient,
    RequestFailedError,
    ResponseTooLargeError,
)
from ghostmap.scope import (
    BudgetExhaustedError,
    MethodNotAllowedError,
    OutOfScopeError,
    RateLimiter,
    RequestBudget,
    ScopeGuard,
)

BASE = "http://127.0.0.1:3000"


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0
        self.sleeps: list[float] = []

    def clock(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


@pytest.fixture
def fake_clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def client(fake_clock: FakeClock):
    guard = ScopeGuard(
        budget=RequestBudget(limit=5),
        rate_limiter=RateLimiter(delay=0.2, clock=fake_clock.clock, sleep=fake_clock.sleep),
    )
    with GhostMapClient(guard=guard) as ghostmap_client:
        yield ghostmap_client


# --- positive ------------------------------------------------------------------


@respx.mock
def test_get_returns_observation(client: GhostMapClient) -> None:
    route = respx.get(f"{BASE}/api/Products").mock(
        return_value=httpx.Response(200, headers={"Content-Type": "application/json"}, content=b'{"data":[]}')
    )
    result = client.get(f"{BASE}/api/Products")

    assert route.call_count == 1
    assert result.method == "GET"
    assert result.url == f"{BASE}/api/Products"
    assert result.status_code == 200
    assert result.body == b'{"data":[]}'
    assert result.header("CONTENT-TYPE") == "application/json"
    assert result.redirect is None
    assert client.guard.budget.used == 1


@respx.mock
def test_head_request(client: GhostMapClient) -> None:
    route = respx.head(f"{BASE}/main.js").mock(return_value=httpx.Response(200))
    result = client.head(f"{BASE}/main.js")
    assert route.call_count == 1
    assert result.method == "HEAD"
    assert result.body == b""


@respx.mock
def test_lowercase_method_is_normalized(client: GhostMapClient) -> None:
    respx.get(f"{BASE}/").mock(return_value=httpx.Response(200))
    assert client.request("get", f"{BASE}/").method == "GET"


@respx.mock
def test_sends_user_agent(client: GhostMapClient) -> None:
    route = respx.get(f"{BASE}/").mock(return_value=httpx.Response(200))
    client.get(f"{BASE}/")
    assert route.calls.last.request.headers["User-Agent"] == USER_AGENT


@respx.mock
def test_repeated_headers_are_kept(client: GhostMapClient) -> None:
    respx.get(f"{BASE}/").mock(
        return_value=httpx.Response(200, headers=[("Set-Cookie", "a=1"), ("Set-Cookie", "b=2")])
    )
    result = client.get(f"{BASE}/")
    assert result.header_values("set-cookie") == ["a=1", "b=2"]
    assert result.header("x-missing") is None


@respx.mock
def test_rate_limit_applies_between_requests(client: GhostMapClient, fake_clock: FakeClock) -> None:
    respx.get(f"{BASE}/a").mock(return_value=httpx.Response(200))
    respx.get(f"{BASE}/b").mock(return_value=httpx.Response(200))
    client.get(f"{BASE}/a")
    client.get(f"{BASE}/b")
    assert fake_clock.sleeps == [pytest.approx(0.2)]


# --- negative: nothing is sent -----------------------------------------------------


@respx.mock
def test_out_of_scope_url_is_not_sent(client: GhostMapClient) -> None:
    route = respx.get("http://evil.com:3000/").mock(return_value=httpx.Response(200))
    with pytest.raises(OutOfScopeError):
        client.get("http://evil.com:3000/")
    assert route.call_count == 0
    assert client.guard.budget.used == 0


@respx.mock
@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
def test_disallowed_method_is_not_sent(client: GhostMapClient, method: str) -> None:
    route = respx.route(url=f"{BASE}/rest/user/login").mock(return_value=httpx.Response(200))
    with pytest.raises(MethodNotAllowedError):
        client.request(method, f"{BASE}/rest/user/login")
    assert route.call_count == 0
    assert client.guard.budget.used == 0


@respx.mock
def test_budget_exhausted_stops_sending(client: GhostMapClient) -> None:
    route = respx.get(url__regex=rf"{BASE}/p\d").mock(return_value=httpx.Response(200))
    for number in range(5):
        client.get(f"{BASE}/p{number}")
    with pytest.raises(BudgetExhaustedError):
        client.get(f"{BASE}/p9")
    assert route.call_count == 5


# --- redirects: recorded, never followed ---------------------------------------------


def test_client_does_not_follow_redirects(client: GhostMapClient) -> None:
    assert client.follow_redirects is False


@respx.mock
def test_in_scope_redirect_is_recorded_not_followed(client: GhostMapClient) -> None:
    respx.get(f"{BASE}/profile").mock(return_value=httpx.Response(302, headers={"Location": "/login"}))
    login = respx.get(f"{BASE}/login").mock(return_value=httpx.Response(200))

    result = client.get(f"{BASE}/profile")

    assert result.status_code == 302
    assert result.redirect is not None
    assert result.redirect.in_scope
    assert result.redirect.target_url == f"{BASE}/login"
    assert login.call_count == 0
    assert client.guard.budget.used == 1


@respx.mock
@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_off_scope_redirect_is_recorded_not_followed(client: GhostMapClient, status: int) -> None:
    respx.get(f"{BASE}/redirect").mock(
        return_value=httpx.Response(status, headers={"Location": "https://evil.com/x"})
    )
    evil = respx.get("https://evil.com/x").mock(return_value=httpx.Response(200))

    result = client.get(f"{BASE}/redirect")

    assert result.redirect is not None
    assert not result.redirect.in_scope
    assert result.redirect.target_url == "https://evil.com/x"
    assert evil.call_count == 0


@respx.mock
def test_redirect_without_location_is_recorded(client: GhostMapClient) -> None:
    respx.get(f"{BASE}/r").mock(return_value=httpx.Response(302))
    result = client.get(f"{BASE}/r")
    assert result.redirect is not None
    assert not result.redirect.in_scope
    assert result.redirect.reason == "empty Location header"


@respx.mock
def test_not_modified_is_not_a_redirect(client: GhostMapClient) -> None:
    respx.get(f"{BASE}/main.js").mock(return_value=httpx.Response(304))
    assert client.get(f"{BASE}/main.js").redirect is None


# --- cookies: no session carried between requests --------------------------------------


@respx.mock
def test_cookies_are_not_carried_to_next_request(client: GhostMapClient) -> None:
    respx.get(f"{BASE}/set").mock(return_value=httpx.Response(200, headers={"Set-Cookie": "token=secret; Path=/"}))
    second = respx.get(f"{BASE}/next").mock(return_value=httpx.Response(200))

    client.get(f"{BASE}/set")
    client.get(f"{BASE}/next")

    assert "cookie" not in second.calls.last.request.headers


# --- errors ------------------------------------------------------------------------


@respx.mock
@pytest.mark.parametrize(
    "error",
    [
        httpx.ReadTimeout("timed out"),
        httpx.ConnectTimeout("timed out"),
        httpx.ConnectError("connection refused"),
    ],
)
def test_transport_error_becomes_request_failed(client: GhostMapClient, error: httpx.TransportError) -> None:
    respx.get(f"{BASE}/slow").mock(side_effect=error)
    with pytest.raises(RequestFailedError) as caught:
        client.get(f"{BASE}/slow")
    assert caught.value.method == "GET"
    assert caught.value.url == f"{BASE}/slow"
    assert caught.value.cause is error
    # The request was attempted, so it still counts against the budget.
    assert client.guard.budget.used == 1


def test_transport_is_configured_without_retries(client: GhostMapClient) -> None:
    # httpx retries inside its connection pool, below the layer respx mocks, so a
    # mocked error can never show a retry. We check the configuration instead.
    transport = client._client._transport
    assert isinstance(transport, httpx.HTTPTransport)
    assert transport._pool._retries == 0


@respx.mock
def test_failed_request_is_not_retried(client: GhostMapClient) -> None:
    route = respx.get(f"{BASE}/down").mock(side_effect=httpx.ConnectError("connection refused"))
    with pytest.raises(RequestFailedError):
        client.get(f"{BASE}/down")
    assert route.call_count == 1


@respx.mock
def test_caller_retry_uses_budget_again(client: GhostMapClient) -> None:
    respx.get(f"{BASE}/down").mock(side_effect=httpx.ConnectError("connection refused"))
    for _ in range(2):
        with pytest.raises(RequestFailedError):
            client.get(f"{BASE}/down")
    assert client.guard.budget.used == 2


# --- timeouts ----------------------------------------------------------------------


def test_default_timeouts() -> None:
    with GhostMapClient() as default_client:
        assert default_client.timeout.connect == 3.0
        assert default_client.timeout.read == 10.0


def test_custom_timeouts() -> None:
    with GhostMapClient(connect_timeout=1.5, read_timeout=20) as custom_client:
        assert custom_client.timeout.connect == 1.5
        assert custom_client.timeout.read == 20


@pytest.mark.parametrize("argument", ["connect_timeout", "read_timeout", "max_body_bytes"])
@pytest.mark.parametrize("value", [0, -1, True])
def test_rejects_invalid_settings(argument: str, value: float) -> None:
    with pytest.raises(ValueError):
        GhostMapClient(**{argument: value})


# --- response body size limit -----------------------------------------------------------


def make_client(max_body_bytes: int) -> GhostMapClient:
    guard = ScopeGuard(rate_limiter=RateLimiter(delay=0))
    return GhostMapClient(guard=guard, max_body_bytes=max_body_bytes)


def test_default_body_limit_is_10_mib() -> None:
    assert DEFAULT_MAX_BODY_BYTES == 10 * 1024 * 1024
    with GhostMapClient() as default_client:
        assert default_client.max_body_bytes == DEFAULT_MAX_BODY_BYTES


@respx.mock
def test_body_exactly_at_limit_is_accepted() -> None:
    respx.get(f"{BASE}/main.js").mock(return_value=httpx.Response(200, content=b"a" * 100))
    with make_client(max_body_bytes=100) as limited:
        assert limited.get(f"{BASE}/main.js").body == b"a" * 100


@respx.mock
def test_body_over_limit_fails_and_uses_budget() -> None:
    respx.get(f"{BASE}/big.js").mock(return_value=httpx.Response(200, content=b"a" * 101))
    with make_client(max_body_bytes=100) as limited:
        with pytest.raises(ResponseTooLargeError) as caught:
            limited.get(f"{BASE}/big.js")
        assert limited.guard.budget.used == 1
    assert isinstance(caught.value, RequestFailedError)
    assert caught.value.limit_bytes == 100
    assert caught.value.url == f"{BASE}/big.js"
    assert "100 bytes" in str(caught.value)


@respx.mock
def test_body_limit_counts_decompressed_size() -> None:
    # 2000 bytes of zeros compress to a few dozen bytes; the limit must see 2000.
    compressed = gzip.compress(b"0" * 2000)
    assert len(compressed) < 100
    respx.get(f"{BASE}/bomb").mock(
        return_value=httpx.Response(200, headers={"Content-Encoding": "gzip"}, content=compressed)
    )
    with make_client(max_body_bytes=1000) as limited:
        with pytest.raises(ResponseTooLargeError):
            limited.get(f"{BASE}/bomb")


@respx.mock
def test_head_with_large_content_length_is_accepted() -> None:
    # HEAD has no body; a large Content-Length alone must not fail the request.
    respx.head(f"{BASE}/main.js").mock(return_value=httpx.Response(200, headers={"Content-Length": "999999999"}))
    with make_client(max_body_bytes=100) as limited:
        result = limited.head(f"{BASE}/main.js")
    assert result.body == b""
    assert result.header("content-length") == "999999999"


@respx.mock
def test_set_cookie_recorded_after_body_read() -> None:
    respx.get(f"{BASE}/").mock(return_value=httpx.Response(200, headers={"Set-Cookie": "language=en"}, content=b"ok"))
    with make_client(max_body_bytes=100) as limited:
        assert limited.get(f"{BASE}/").header_values("set-cookie") == ["language=en"]


def test_default_guard_is_created() -> None:
    with GhostMapClient() as default_client:
        assert default_client.guard.budget.limit == 150


@pytest.mark.parametrize(
    ("cause", "kind"),
    [
        (httpx.ReadTimeout("slow"), "timeout"),
        (httpx.ConnectTimeout("slow"), "timeout"),
        (httpx.ConnectError("refused"), "connection_error"),
        (httpx.DecodingError("bad gzip"), "invalid_response"),
    ],
)
def test_failure_kind(cause: Exception, kind: str) -> None:
    assert RequestFailedError("GET", "/x", "failed", cause=cause).kind == kind
