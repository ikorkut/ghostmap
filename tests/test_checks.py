"""Tests for the security checks (D22). Only synthetic responses; nothing is sent."""

import pytest

from ghostmap.checks import run_checks
from ghostmap.checks.base import Response
from ghostmap.checks.cookies import parse_cookie
from ghostmap.checks.cors import LIMITATION, WILDCARD_CONTEXT
from ghostmap.checks.csp import parse_policies
from ghostmap.models import CheckResult
from ghostmap.redaction import mask_headers


def page(*headers: tuple[str, str], target: str = "/", body: bytes | None = None, **other) -> Response:
    """An HTML response."""
    return response(("Content-Type", "text/html; charset=utf-8"), *headers, target=target, body=body, **other)


def response(*headers: tuple[str, str], target: str = "/", status: int = 200, body: bytes | None = None, **other) -> Response:
    return Response(target, "E-" + target, status, mask_headers(list(headers)), body=body, **other)


def results(check_id: str, *responses: Response) -> list[CheckResult]:
    return [result for result in run_checks(list(responses)) if result.check_id == check_id]


def only(check_id: str, *responses: Response) -> CheckResult:
    (result,) = results(check_id, *responses)
    return result


def csp(*values: str) -> Response:
    return page(*(("Content-Security-Policy", value) for value in values))


# --- grouping


def test_same_observation_is_one_result_with_all_paths() -> None:
    result = only("headers.nosniff", response(target="/a"), response(target="/b"), response(target="/a"))
    assert (result.outcome, result.affected, result.evidence_ids) == ("issue", ["/a", "/b"], ["E-/a", "E-/b"])


def test_different_observations_are_separate_results() -> None:
    good = response(("X-Content-Type-Options", "nosniff"), target="/good")
    found = results("headers.nosniff", good, response(target="/bad"))
    assert [(r.outcome, r.affected) for r in found] == [("pass", ["/good"]), ("issue", ["/bad"])]


def test_default_response_gives_no_result() -> None:
    result = only("csp.present", page(target="/main.js.map", is_default=True))
    assert (result.outcome, result.affected) == ("inconclusive", [])


def test_every_check_reports_something_even_without_responses() -> None:
    found = run_checks([])
    assert {result.outcome for result in found} == {"inconclusive"}
    assert len({result.check_id for result in found}) == len(found) == 22


# --- headers


@pytest.mark.parametrize(
    ("value", "outcome"), [("nosniff", "pass"), ("NoSniff", "pass"), ("none", "issue"), ("x, nosniff", "issue"), ("", "issue")]
)
def test_nosniff(value: str, outcome: str) -> None:
    assert only("headers.nosniff", response(("X-Content-Type-Options", value))).outcome == outcome


@pytest.mark.parametrize(
    ("headers", "outcome"),
    [
        ([], "issue"),
        ([("X-Frame-Options", "SAMEORIGIN")], "pass"),
        ([("X-Frame-Options", "deny")], "pass"),
        ([("X-Frame-Options", "ALLOW-FROM http://a")], "issue"),  # no longer supported by browsers
        ([("Content-Security-Policy", "frame-ancestors 'none'")], "pass"),
        ([("Content-Security-Policy", "frame-ancestors *")], "issue"),
        # frame-ancestors wins over X-Frame-Options
        ([("Content-Security-Policy", "frame-ancestors *"), ("X-Frame-Options", "DENY")], "issue"),
        ([("Content-Security-Policy", "frame-ancestors *, frame-ancestors 'self'")], "pass"),
    ],
)
def test_frame_protection(headers: list[tuple[str, str]], outcome: str) -> None:
    assert only("headers.frame_protection", page(*headers)).outcome == outcome


def test_frame_ancestors_in_meta_has_no_effect() -> None:
    body = b'<meta http-equiv="Content-Security-Policy" content="frame-ancestors \'none\'">'
    assert only("headers.frame_protection", page(body=body)).outcome == "issue"
    assert only("csp.present", page(body=body)).outcome == "issue"


@pytest.mark.parametrize(
    ("value", "outcome"),
    [
        ("no-referrer", "pass"),
        ("unsafe-url", "issue"),
        ("unsafe-url, strict-origin", "pass"),  # the last known value counts
        ("strict-origin, unknown", "pass"),
        ("unknown", "issue"),
    ],
)
def test_referrer_policy(value: str, outcome: str) -> None:
    assert only("headers.referrer_policy", page(("Referrer-Policy", value))).outcome == outcome


def test_missing_referrer_policy_names_the_browser_default() -> None:
    result = only("headers.referrer_policy", page())
    assert result.outcome == "issue" and "strict-origin-when-cross-origin" in result.context[0]


def test_referrer_policy_in_meta_counts() -> None:
    assert only("headers.referrer_policy", page(body=b'<META name="Referrer" content="no-referrer">')).outcome == "pass"


def test_permissions_policy() -> None:
    assert only("headers.permissions_policy", page(("Permissions-Policy", "payment=(self)"))).outcome == "pass"
    assert only("headers.permissions_policy", page()).outcome == "issue"


@pytest.mark.parametrize("headers", [[], [("Strict-Transport-Security", "max-age=1")]])
def test_hsts_is_not_applicable_over_http(headers: list[tuple[str, str]]) -> None:
    assert only("headers.hsts", page(*headers)).outcome == "not_applicable"


@pytest.mark.parametrize(
    "check_id", ["csp.present", "headers.frame_protection", "headers.referrer_policy", "headers.permissions_policy"]
)
def test_page_checks_ignore_json_and_redirects(check_id: str) -> None:
    json_answer = response(("Content-Type", "application/json"), target="/api")
    redirect = page(target="/redirect", status=302)
    assert only(check_id, json_answer, redirect).affected == []
    assert only(check_id, json_answer, redirect, page(target="/page")).affected == ["/page"]


# --- Content-Security-Policy


def test_parse_policies() -> None:
    assert parse_policies(["Default-Src 'self';; script-src a b; SCRIPT-SRC c", "img-src *, ;,"]) == [
        {"default-src": ["'self'"], "script-src": ["a", "b"]},  # the repeated directive is ignored
        {"img-src": ["*"]},
    ]


def test_missing_policy() -> None:
    assert only("csp.present", page()).outcome == "issue"
    assert only("csp.script_src", page()).outcome == "not_applicable"


def test_report_only_does_not_protect() -> None:
    result = only("csp.present", page(("Content-Security-Policy-Report-Only", "default-src 'none'")))
    assert result.outcome == "issue" and "Report-Only" in result.summary


def test_policy_in_meta_counts() -> None:
    body = b'<meta http-equiv="content-security-policy" content="script-src \'self\'">'
    assert only("csp.present", page(body=body)).outcome == "pass"
    assert only("csp.script_src", page(body=body)).outcome == "pass"


@pytest.mark.parametrize(
    ("policy", "weakness"),
    [
        ("script-src 'self'", None),
        ("default-src 'none'", None),
        ("img-src 'self'", "not restricted"),
        ("script-src 'self' 'UNSAFE-INLINE'", "inline"),
        ("default-src 'unsafe-inline'", "inline"),
        ("default-src 'unsafe-inline'; script-src 'self'", None),
        ("script-src 'unsafe-inline' 'nonce-abc'", None),
        ("script-src 'unsafe-inline' 'nonce-abcdefghij0123456789abcdefghij'", None),  # masked before the check
        ("script-src 'unsafe-inline' 'sha256-abcdefghij0123456789abcdefghijabcdefghij012='", None),
        ("script-src 'unsafe-eval' 'nonce-abc'", "eval"),
        ("script-src *", "any host"),
        ("script-src https:", "any host"),
        ("script-src https: 'nonce-abc' 'strict-dynamic'", None),
        ("script-src https://cdn.example.com", None),
    ],
)
def test_script_weaknesses(policy: str, weakness: str | None) -> None:
    result = only("csp.script_src", csp(policy))
    assert result.outcome == ("issue" if weakness else "pass")
    assert (weakness or "") in result.summary


@pytest.mark.parametrize(
    ("check_id", "policy", "outcome"),
    [
        ("csp.object_src", "object-src 'none'", "pass"),
        ("csp.object_src", "default-src 'self'", "pass"),
        ("csp.object_src", "script-src 'self'", "issue"),
        ("csp.object_src", "object-src *", "issue"),
        ("csp.base_uri", "base-uri 'self'", "pass"),
        ("csp.base_uri", "default-src 'none'", "issue"),  # no fallback
        ("csp.base_uri", "base-uri *", "issue"),
    ],
)
def test_object_src_and_base_uri(check_id: str, policy: str, outcome: str) -> None:
    assert only(check_id, csp(policy)).outcome == outcome


def test_weakness_counts_only_if_every_restricting_policy_has_it() -> None:
    weak, strict, unrelated = "script-src 'unsafe-inline'", "script-src 'self'", "img-src 'self'"
    assert only("csp.script_src", csp(weak, strict)).outcome == "pass"
    assert only("csp.script_src", csp(weak, unrelated)).outcome == "issue"
    assert only("csp.script_src", csp(strict, unrelated)).outcome == "pass"


# --- cookies


def cookie(value: str) -> Response:
    return response(("Set-Cookie", value))


def test_no_cookie_is_inconclusive_and_not_a_pass() -> None:
    result = only("cookies.httponly", page())
    assert result.outcome == "inconclusive" and "without a session" in result.summary


@pytest.mark.parametrize(
    ("value", "outcomes"),  # HttpOnly, Secure, SameSite, Domain
    [
        ("sid=1", ["issue", "issue", "issue", "pass"]),
        ("sid=1; HttpOnly; Secure; SameSite=Strict", ["pass"] * 4),
        ("sid=1; httponly; SECURE; samesite=lax; Domain=a.test", ["pass", "pass", "pass", "issue"]),
        ("sid=1; Secure; SameSite=None", ["issue", "pass", "issue", "pass"]),
        ("sid=1; SameSite=Other; Domain=", ["issue", "issue", "issue", "pass"]),
        ("sid=1; Max-Age=later", ["issue", "issue", "issue", "pass"]),
    ],
)
def test_cookie_attributes(value: str, outcomes: list[str]) -> None:
    ids = ["cookies.httponly", "cookies.secure", "cookies.samesite", "cookies.domain"]
    assert [only(check_id, cookie(value)).outcome for check_id in ids] == outcomes


@pytest.mark.parametrize(
    ("attributes", "judged"),
    [
        ("Max-Age=0", False),
        ("Expires=Thu, 01 Jan 1970 00:00:00 GMT", False),
        ("Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=60", True),  # Max-Age wins
        ("Expires=Fri, 01 Jan 2100 00:00:00 GMT", True),
        ("Expires=never", True),
    ],
)
def test_deleted_cookie_is_not_judged(attributes: str, judged: bool) -> None:
    assert (only("cookies.httponly", cookie(f"sid=; {attributes}")).outcome == "issue") is judged


def test_each_cookie_has_its_own_result_without_its_value() -> None:
    both = response(("Set-Cookie", "a=firstvalue"), ("Set-Cookie", "b=secondvalue; HttpOnly"))
    found = results("cookies.httponly", both)
    assert [(r.outcome, r.summary.split("'")[1]) for r in found] == [("issue", "a"), ("pass", "b")]
    assert "value" not in str(run_checks([both]))


def test_parse_cookie_without_a_name() -> None:
    assert parse_cookie("<redacted>; Secure") == ("", {"secure": ""})


# --- CORS


def cors(*values: str, credentials: str | None = None) -> CheckResult:
    headers = [("Access-Control-Allow-Origin", value) for value in values]
    if credentials:
        headers.append(("Access-Control-Allow-Credentials", credentials))
    return only("cors.allow_origin", response(*headers))


def test_wildcard_without_credentials_has_the_context_for_the_trust_engine() -> None:
    result = cors("*")
    assert result.outcome == "issue"
    assert result.context == [
        "Access-Control-Allow-Origin: * without credentials – browsers do not send cookies to such endpoints cross-origin",
        LIMITATION.text,
    ]


def test_wildcard_with_credentials_is_described_differently() -> None:
    result = cors("*", credentials="TRUE")
    assert result.outcome == "issue" and "credentials" in result.summary
    assert WILDCARD_CONTEXT.text not in result.context


@pytest.mark.parametrize(
    ("values", "outcome", "text"),
    [
        ([], "inconclusive", "no Access-Control-Allow-Origin"),
        (["http://a.test"], "inconclusive", "one specific origin"),
        (["null"], "issue", "'null'"),
        (["*", "http://a.test"], "issue", "several"),
    ],
)
def test_other_cors_answers_always_name_the_limitation(values: list[str], outcome: str, text: str) -> None:
    result = cors(*values)
    assert result.outcome == outcome and text in result.summary
    assert LIMITATION.text in result.context
