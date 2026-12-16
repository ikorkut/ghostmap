"""Tests for ghostmap.prober (D6-D8, D16, D17). Synthetic server behind respx, no network."""

import gzip
import hashlib
import itertools
import json
from collections.abc import Callable
from datetime import UTC, datetime

import httpx
import pytest
import respx

from ghostmap.collector import CollectedFile, CollectionResult
from ghostmap.http import GhostMapClient
from ghostmap.models import Candidate, ProbeRun, SourceRef
from ghostmap.prober import ProbeNotApprovedError, _Run, area_of, probe
from ghostmap.probe_policy import ApprovedFile, ApprovedProbes
from ghostmap.scope import RateLimiter, RequestBudget, ScopeGuard

BASE = "http://127.0.0.1:3000"
NOW = datetime(2026, 1, 1, tzinfo=UTC)
JS = b"main"
SHA = hashlib.sha256(JS).hexdigest()
INDEX = b"<title>Shop</title><body>start page</body>"
NOT_FOUND = httpx.Response(404, headers={"Content-Type": "text/html"}, text="nothing here")

Reply = httpx.Response | Exception | Callable[[httpx.Request], httpx.Response]


def ok(data: object) -> httpx.Response:
    return httpx.Response(200, json=data)


class Server:
    """Answers every request of the test and records (method, path with query)."""

    def __init__(self) -> None:
        self.replies: dict[str, Reply | list[Reply]] = {}
        self.default: Reply = NOT_FOUND
        self.requests: list[tuple[str, str]] = []
        self.raw: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        target = request.url.raw_path.decode()
        self.requests.append((request.method, target))
        self.raw.append(request)
        reply = self.replies.get(target, self.default)
        if isinstance(reply, list):
            reply = reply.pop(0) if len(reply) > 1 else reply[0]
        if isinstance(reply, Exception):
            raise reply
        if callable(reply):
            return reply(request)
        return httpx.Response(reply.status_code, headers=reply.headers, content=reply.content)

    def sent(self, target: str) -> list[str]:
        return [method for method, path in self.requests if path == target]

    @property
    def probes(self) -> list[str]:
        return [path for _, path in self.requests if "canary" not in path and not path.endswith(".map")]


@pytest.fixture
def server():
    with respx.mock(assert_all_called=False) as router:
        fake = Server()
        router.route(host="127.0.0.1", port=3000).mock(side_effect=fake)
        yield fake


def candidate(target: str = "/rest/x", **overrides) -> Candidate:
    source = SourceRef(
        file_url=BASE + "/main.js", offset=0, line=1, column=1, pattern="p", http_method="GET", snippet="s",
        has_runtime_params=overrides.pop("runtime_params", False),
    )
    fields = {
        "path": target,
        "category": "server_api",
        "parametric": False,
        "extraction_confidence": "high",
        "http_methods": ["GET"],
        "sources": [source],
    }
    return Candidate(**{**fields, **overrides})


def collection(*files: tuple[str, bytes]) -> CollectionResult:
    return CollectionResult(
        base_url=BASE + "/",
        index_status=200,
        index_size=len(INDEX),
        index_sha256=hashlib.sha256(INDEX).hexdigest(),
        index_content_type="text/html",
        index_html=INDEX,
        files=[
            CollectedFile(
                url=BASE + path, depth=0, referrer=BASE, discovered_by="script_src", status_code=200,
                content_type="text/javascript", size=len(body), sha256=hashlib.sha256(body).hexdigest(), content=body,
            )
            for path, body in (files or (("/main.js", JS),))
        ],
        skipped=[],
        requests_used=1,
    )


def approval(*targets: str) -> ApprovedProbes:
    return ApprovedProbes(
        approved_by="Tester",
        approved_on="2026-01-01",
        files=[{"url": BASE + "/main.js", "sha256": SHA}],
        requests=[{"request": target, "reason": "test"} for target in targets],
    )


def run(
    *candidates: Candidate,
    approved: ApprovedProbes | None = None,
    budget: int = 150,
    files: CollectionResult | None = None,
    max_body_bytes: int = 10_000,
) -> ProbeRun:
    guard = ScopeGuard(budget=RequestBudget(budget), rate_limiter=RateLimiter(delay=0))
    codes = (f"c{number}" for number in itertools.count(1))
    with GhostMapClient(guard=guard, max_body_bytes=max_body_bytes) as client:
        return probe(
            client,
            files or collection(),
            list(candidates),
            approved or approval(*dict.fromkeys(c.request_target for c in candidates)),
            now=lambda: NOW,
            new_code=lambda: next(codes),
        )


# --- approval ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("files", "difference"),
    [
        (collection(("/main.js", b"changed")), f"changed: {BASE}/main.js"),
        (collection(("/main.js", JS), ("/new.js", b"new")), f"added: {BASE}/new.js"),
        (collection(("/other.js", JS)), f"removed: {BASE}/main.js"),
    ],
)
def test_changed_manifest_sends_nothing(server: Server, files: CollectionResult, difference: str) -> None:
    result = run(candidate(), files=files)
    assert server.requests == []
    assert result.status == "re-approval required"
    assert difference in result.manifest_differences
    assert result.observations[0].not_probed_reasons == ["re-approval required"]


def test_unapproved_and_blocked_candidates_are_recorded_but_not_sent(server: Server) -> None:
    mint = candidate("/rest/web3/nftMintListen")
    users = candidate("/api/Users/{param1}", parametric=True)
    result = run(candidate(), candidate("/rest/new"), mint, users, approved=approval("/rest/x"))
    assert set(server.probes) == {"/rest/x"}
    reasons = {o.request_target: o.not_probed_reasons for o in result.observations}
    assert reasons["/rest/new"] == ["not_approved"]
    assert reasons["/rest/web3/nftMintListen"] == ["denylisted", "needs_review"]
    assert reasons["/api/Users/{param1}"] == ["parametric"]
    assert result.status == "completed"


def test_approval_does_not_override_the_probe_rules(server: Server) -> None:
    post_only = candidate("/rest/y", http_methods=["POST"])
    result = run(candidate("/rest/reset"), post_only, approved=approval("/rest/reset", "/rest/y"))
    assert server.probes == []
    assert [o.not_probed_reasons for o in result.observations] == [["needs_review"], ["method_outside_policy"]]


def test_last_check_refuses_a_request_that_is_not_approved(server: Server) -> None:
    with GhostMapClient(guard=ScopeGuard(rate_limiter=RateLimiter(delay=0))) as client:
        state = _Run(client, collection(), approval("/rest/x"), lambda: NOW, lambda: "c")
        with pytest.raises(ProbeNotApprovedError):
            state.send_probe("GET", "/rest/other")
    assert server.requests == []


def test_approved_request_missing_from_the_scan_is_reported(server: Server) -> None:
    result = run(candidate(), approved=approval("/rest/x", "/rest/gone"))
    assert result.approved_not_found == ["/rest/gone"]
    assert server.sent("/rest/gone") == []


# --- order of the run ---------------------------------------------------------------------------------


def test_order_of_requests(server: Server) -> None:
    low = candidate("/api/a", extraction_confidence="low", http_methods=[])
    medium = candidate("/api/b", extraction_confidence="medium")
    run(low, medium, candidate("/rest/z"), candidate("/rest/y"))
    one_pass = ["/rest/y", "/rest/z", "/api/b", "/api/a"]
    assert [path for _, path in server.requests] == [
        "/ghostmap-canary-c1",
        "/ghostmap-canary-c2",
        "/rest/ghostmap-canary-c3",
        "/rest/ghostmap-canary-c4",
        "/api/ghostmap-canary-c5",
        "/api/ghostmap-canary-c6",
        "/main.js.map",
        *one_pass,
        *one_pass,
        "/ghostmap-canary-c7",
        "/rest/ghostmap-canary-c8",
        "/api/ghostmap-canary-c9",
    ]
    assert {method for method, _ in server.requests} == {"GET"}


def test_same_request_from_two_candidates_is_sent_once_per_pass(server: Server) -> None:
    result = run(candidate("/profile"), candidate("/profile", category="server_page"))
    assert len(server.sent("/profile")) == 2
    assert [o.status for o in result.observations] == ["probed", "probed"]


def test_no_source_map_request_without_main_js(server: Server) -> None:
    files = collection(("/app.js", JS))
    approved = approval("/rest/x").model_copy(update={"files": (ApprovedFile(url=BASE + "/app.js", sha256=SHA),)})
    result = run(candidate(), files=files, approved=approved)
    assert result.source_map is None
    assert not [path for _, path in server.requests if path.endswith(".map")]


def test_source_map_is_compared_with_the_default_response(server: Server) -> None:
    assert run(candidate()).source_map.baseline.level == "exact"
    server.replies["/main.js.map"] = ok({"version": 3, "sources": ["a.ts"]})
    found = run(candidate()).source_map
    assert (found.status_code, found.baseline.level) == (200, "different")


def test_largest_run_stays_at_112_prober_requests(server: Server) -> None:
    """D8: 6 + 1 + 3 x 34 + 3 = 112; with at most 25 from the collector this is 137 of 150."""
    counter = itertools.count()
    server.default = lambda request: (
        NOT_FOUND if "canary" in request.url.path else httpx.Response(200, text=f"{next(counter)}")
    )
    targets = [f"/rest/t{number}" for number in range(34)]
    result = run(*[candidate(target) for target in targets])
    assert (result.requests_used, result.status) == (112, "completed")


# --- default response (soft 404) ------------------------------------------------------------------------


def test_soft_404_is_marked(server: Server) -> None:
    server.default = lambda request: httpx.Response(200, html=f"<title>Shop</title>no {request.url.path}")
    server.replies["/rest/real"] = ok({"data": [1]})
    fake, real = run(candidate("/rest/fake"), candidate("/rest/real")).observations
    assert fake.matches_default_response is True
    assert fake.attempts[0].baseline.model_dump() == {"level": "normalized", "reference": "/rest canary 1"}
    assert fake.notes == ["indistinguishable from server default response"]
    assert (real.matches_default_response, real.notes) == (False, [])


def test_index_page_counts_as_default_response(server: Server) -> None:
    server.replies["/profile"] = httpx.Response(200, headers={"Content-Type": "text/html"}, content=INDEX)
    observation = run(candidate("/profile", category="server_page")).observations[0]
    assert observation.attempts[0].baseline.model_dump() == {"level": "exact", "reference": "index page"}


def test_similar_is_not_a_match(server: Server) -> None:
    server.default = httpx.Response(200, html="<title>Shop</title>" + "a" * 100)
    server.replies["/rest/x"] = httpx.Response(200, html="<title>Shop</title>" + "b" * 100)
    observation = run(candidate()).observations[0]
    assert observation.attempts[0].baseline.level == "similar"
    assert observation.matches_default_response is False


def test_area_without_a_canary_answer_is_not_probed(server: Server) -> None:
    for code in ("c3", "c4"):
        server.replies[f"/rest/ghostmap-canary-{code}"] = httpx.ReadTimeout("slow")
    result = run(candidate("/rest/x"), candidate("/api/x"))
    by_target = {o.request_target: o for o in result.observations}
    assert by_target["/rest/x"].not_probed_reasons == ["no_baseline"]
    assert by_target["/api/x"].status == "probed"
    assert result.status == "incomplete"
    assert result.baseline_check == "not_completed"


# --- closing canaries ------------------------------------------------------------------------------------


def test_stable_baseline(server: Server) -> None:
    result = run(candidate())
    assert (result.baseline_check, result.warnings) == ("stable", [])
    assert [c.area for c in result.canaries if c.phase == "closing"] == ["/", "/rest", "/api"]


def test_changed_default_response_is_baseline_drift(server: Server) -> None:
    server.replies["/rest/ghostmap-canary-c8"] = httpx.Response(503, text="maintenance")
    result = run(candidate())
    assert result.baseline_check == "drift"
    assert result.warnings == ["baseline drift detected – results may be unreliable"]


def test_failed_closing_canary_is_not_called_stable(server: Server) -> None:
    server.replies["/api/ghostmap-canary-c9"] = httpx.ReadTimeout("slow")
    result = run(candidate())
    assert result.baseline_check == "not_completed"
    assert result.warnings == ["baseline could not be re-checked at the end of the run"]


# --- repeated observation ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("replies", "attempts", "stability"),
    [
        ([ok({"a": 1})], 2, "stable"),
        ([ok({"a": 1}), ok({"a": 2}), ok({"a": 3})], 3, "content_varies"),
        ([ok({"a": 1}), httpx.Response(500), ok({"a": 1})], 3, "unstable"),
        ([httpx.ReadTimeout("slow"), ok({"a": 1}), ok({"a": 1})], 3, "stable"),
        ([httpx.ReadTimeout("slow"), ok({"a": 1}), httpx.ReadTimeout("slow")], 3, "single"),
    ],
)
def test_third_attempt_and_stability(server: Server, replies: list[Reply], attempts: int, stability: str) -> None:
    server.replies["/rest/x"] = replies
    observation = run(candidate()).observations[0]
    assert (len(observation.attempts), observation.stability) == (attempts, stability)


def test_disagreeing_attempts_have_no_default_response_verdict(server: Server) -> None:
    server.replies["/rest/x"] = [ok({"a": 1}), NOT_FOUND, NOT_FOUND]
    observation = run(candidate()).observations[0]
    assert (observation.matches_default_response, observation.notes) == (None, [])


def test_head_follows_a_body_over_the_limit(server: Server) -> None:
    server.replies["/rest/x"] = lambda request: httpx.Response(200, content=b"" if request.method == "HEAD" else b"x" * 20_000)
    observation = run(candidate()).observations[0]
    assert server.sent("/rest/x") == ["GET", "HEAD"]
    assert [a.outcome for a in observation.attempts] == ["too_large", "response"]
    assert observation.attempts[1].fingerprint is None
    assert observation.stability == "none"


# --- budget and stopping ---------------------------------------------------------------------------------------


def test_budget_ends_in_pass_one(server: Server) -> None:
    result = run(candidate("/rest/a"), candidate("/rest/b"), budget=11)  # 6 + 1 + one probe + 3
    assert server.probes == ["/rest/a"]
    assert (result.status, result.stop_reason) == ("incomplete", "budget_exhausted")
    assert [o.not_probed_reasons for o in result.observations] == [[], ["budget_exhausted"]]
    assert result.baseline_check == "stable"  # the closing canaries have a reserve
    assert result.requests_used == 11


def test_budget_ends_in_pass_two_after_every_target_was_seen(server: Server) -> None:
    result = run(candidate("/rest/a"), candidate("/rest/b"), budget=13)
    assert server.probes == ["/rest/a", "/rest/b", "/rest/a"]
    assert [o.stability for o in result.observations] == ["stable", "single"]
    assert result.status == "incomplete"


def test_budget_ends_during_the_canaries(server: Server) -> None:
    result = run(candidate(), budget=4)
    assert server.probes == []
    assert (result.status, result.baseline_check) == ("incomplete", "not_completed")


def test_rate_limit_answer_stops_the_run(server: Server) -> None:
    server.replies["/rest/a"] = httpx.Response(429)
    result = run(candidate("/rest/a"), candidate("/rest/b"))
    assert server.requests[-1] == ("GET", "/rest/a")  # nothing after it, not even closing canaries
    assert result.observations[0].attempts[0].outcome == "rate_limited"
    assert result.observations[1].not_probed_reasons == ["rate_limited"]
    assert (result.stop_reason, result.baseline_check) == ("rate_limited", "not_completed")


@pytest.mark.parametrize("error", [httpx.ConnectError("refused"), httpx.ReadTimeout("slow")])
def test_three_failures_in_a_row_stop_the_run(server: Server, error: Exception) -> None:
    targets = [f"/rest/{name}" for name in "abcd"]
    server.replies.update(dict.fromkeys(targets, error))
    result = run(*[candidate(target) for target in targets])
    assert server.probes == targets[:3]
    assert result.stop_reason == "target_unavailable"
    assert result.observations[3].not_probed_reasons == ["target_unavailable"]


def test_an_answer_resets_the_failure_count(server: Server) -> None:
    failing = ["/rest/a", "/rest/b", "/rest/d", "/rest/e"]
    server.replies.update(dict.fromkeys(failing, httpx.ReadTimeout("slow")))
    result = run(*[candidate(f"/rest/{name}") for name in "abcde"])
    assert "/rest/e" in server.probes[:5]
    assert result.observations[2].status == "probed"


# --- outcomes -----------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("reply", "outcome", "status"),
    [
        (ok({}), "response", 200),
        (httpx.Response(404), "response", 404),
        (httpx.Response(405), "response", 405),
        (httpx.Response(500), "response", 500),
        (httpx.Response(401), "access_denied", 401),
        (httpx.Response(403), "access_denied", 403),
        (httpx.Response(302, headers={"Location": "/login"}), "redirected", 302),
        (httpx.ReadTimeout("slow"), "timeout", None),
        (httpx.ConnectError("refused"), "connection_error", None),
        (httpx.Response(200, content=b"x" * 20_000), "too_large", None),
    ],
)
def test_outcomes(server: Server, reply: Reply, outcome: str, status: int | None) -> None:
    server.replies["/rest/x"] = reply
    attempt = run(candidate()).observations[0].attempts[0]
    assert (attempt.outcome, attempt.status_code) == (outcome, status)
    assert (attempt.error is None) == (status is not None)


def test_broken_compression_does_not_stop_the_run(server: Server) -> None:
    server.replies["/rest/x"] = lambda _: httpx.Response(
        200, headers={"Content-Encoding": "gzip"}, stream=httpx.ByteStream(gzip.compress(b"abc")[:5] + b"broken")
    )
    result = run(candidate())
    assert result.observations[0].attempts[0].outcome == "invalid_response"
    assert result.status == "completed"


def test_off_scope_redirect_is_recorded_and_not_followed(server: Server) -> None:
    target = "/redirect?to=https://example.com"
    server.replies[target] = httpx.Response(302, headers={"Location": "https://example.com"})
    redirect = run(candidate(target, category="server_page")).observations[0].attempts[0].redirect
    assert (redirect.target_url, redirect.in_scope) == ("https://example.com", False)
    assert {request.url.host for request in server.raw} == {"127.0.0.1"}


# --- privacy and notes ----------------------------------------------------------------------------------------------


def test_output_contains_no_body_cookie_token_or_email(server: Server) -> None:
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl"
    server.replies["/rest/x"] = httpx.Response(
        200,
        headers={"Set-Cookie": "sid=cookievalue; HttpOnly", "X-Info": f"user@example.com {jwt}"},
        json={"name": "bodyvalue", "user@example.com": jwt},
    )
    result = run(candidate())
    output = result.model_dump_json()
    for secret in ("cookievalue", "user@example.com", jwt, "bodyvalue"):
        assert secret not in output
    attempt = result.observations[0].attempts[0]
    assert ("set-cookie", "sid=<redacted>; HttpOnly") in attempt.headers
    assert attempt.body is not None  # still available in memory for checks/
    assert "body" not in json.loads(output)["observations"][0]["attempts"][0]


def test_requests_carry_no_session(server: Server) -> None:
    server.default = httpx.Response(404, headers={"Set-Cookie": "sid=1"}, text="nothing here")
    run(candidate())
    assert len(server.raw) > 5
    assert not [r for r in server.raw if "cookie" in r.headers or "authorization" in r.headers]


def test_runtime_params_note_is_kept(server: Server) -> None:
    server.replies["/rest/x"] = ok({"a": 1})
    observation = run(candidate(runtime_params=True)).observations[0]
    assert observation.notes == ["probe differs from the code's request: runtime params omitted"]
    assert server.sent("/rest/x") == ["GET", "GET"]


@pytest.mark.parametrize(
    ("target", "area"),
    [("/rest/a", "/rest"), ("/api/a?x=/rest/", "/api"), ("/restaurant", "/"), ("/apis/x", "/"), ("/profile", "/"), ("/api", "/api")],
)
def test_area_of(target: str, area: str) -> None:
    assert area_of(target) == area
