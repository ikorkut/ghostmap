"""Tests for the trust engine. The rules come from docs/trust-rules.md; the tests use the same rule IDs."""

import re
from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import ValidationError

from ghostmap.checks import run_checks
from ghostmap.checks.base import Response
from ghostmap.checks.offline import INFERRED_INDEX_HEADERS
from ghostmap.models import CheckResult, SourceLocation
from ghostmap.trust import (
    CONFIGURATION_PATH,
    DRIFT_REASON,
    UNCHECKED_REASON,
    MEMORIES_PATH,
    Case,
    PathFacts,
    RuleMissingError,
    assess,
    build_cases,
    contextual_impact,
    evaluate,
    final_status,
    is_session_cookie,
    observation_confidence,
)
from ghostmap.trust_texts import IMPACT_RULES, REMEDIATIONS

ROOT = Path(__file__).resolve().parents[1]
DOCUMENT = (ROOT / "docs" / "trust-rules.md").read_text(encoding="utf-8")
NOW = datetime(2026, 1, 1, tzinfo=UTC)
SOURCE = SourceLocation(file_url="http://127.0.0.1:3000/main.js", offset=7)
IDS = ("E-0005", "E-0006")


def facts(**changes) -> PathFacts:
    return PathFacts(**({"status_codes": (200, 200), "repeats": frozenset(IDS), "sources": (SOURCE,)} | changes))


def case(check_id: str = "headers.nosniff", summary: str = "no X-Content-Type-Options", **changes) -> Case:
    values = {
        "check_id": check_id, "outcome": "issue", "summary": summary, "context": (), "target_path": "/rest/a",
        "evidence_ids": IDS, "path": facts(), "seen_in": frozenset(IDS),
    }  # fmt: skip
    return Case(**(values | changes))


def result(check_id: str, outcome: str, summary: str, affected: list[str], ids: list[str], context=()) -> CheckResult:
    return CheckResult(
        check_id=check_id, outcome=outcome, summary=summary, affected=affected, evidence_ids=ids, context=list(context)
    )


# --- the document is the source


def table_rows(prefix: str) -> list[list[str]]:
    lines = [line for line in DOCUMENT.splitlines() if line.startswith(f"| {prefix}")]
    return [[cell.strip() for cell in line.strip("|").split(" | ")] for line in lines]


def test_impact_levels_and_reasons_are_those_of_the_document() -> None:
    levels = {"high", "medium", "low", "none"}
    written = {rule: (level if level in levels else "", reason) for rule, _, level, reason, _ in table_rows("T-IMP-")}
    assert len(written) == 41
    assert written == IMPACT_RULES


def test_remediation_texts_are_those_of_the_document() -> None:
    sections = re.findall(r"### (T-REM-\d+): .*?\n\n(.*?)(?=\n\n### |\n\n## )", DOCUMENT, re.DOTALL)
    assert len(sections) == 14
    assert dict(sections) == REMEDIATIONS
    assert all("**Principle:**" in text and "**Example (Express/Node):**" in text for text in REMEDIATIONS.values())


def test_code_and_document_have_the_same_rule_ids() -> None:
    code = "".join((ROOT / "src" / "ghostmap" / name).read_text() for name in ("trust.py", "trust_texts.py"))
    pattern = r"T-(?:CONF|IMP|STAT|GRP|EXP|REM)-\d+"
    # Rules on JavaScript observations (D20), and a sentence that the report will show.
    waiting = {"T-CONF-2", "T-CONF-6"}
    assert set(re.findall(pattern, DOCUMENT)) - set(re.findall(pattern, code)) == waiting
    assert set(re.findall(pattern, code)) <= set(re.findall(pattern, DOCUMENT))


# --- 1. confidence


@pytest.mark.parametrize(
    ("given", "answer", "rules"),
    [
        (case(), "high", ("T-CONF-1",)),
        (case(path=facts(content_varies=True)), "high", ("T-CONF-1", "T-CONF-7")),  # captcha
        # The default response is a real response: its properties count, only existence does not.
        (case(path=facts(matches_default_response=True)), "high", ("T-CONF-1",)),
        (case(path=facts(repeats=frozenset({IDS[0]}), status_codes=(200,))), "medium", ("T-CONF-3",)),
        (case(seen_in=frozenset({IDS[0]})), "medium", ("T-CONF-3",)),
        (case(path=facts(repeats=frozenset({IDS[0]}), identical=frozenset({"E-0001"}))), "high", ("T-CONF-1", "T-CONF-7")),
        (case(context=(f"/: {INFERRED_INDEX_HEADERS}",)), "medium", ("T-CONF-3",)),
        (case(path=facts(status_codes=(200, 500))), "low", ("T-CONF-4",)),
        (case(path=facts(status_codes=(200, 500)), seen_in=frozenset({IDS[0]})), "low", ("T-CONF-4", "T-CONF-10")),
        (case(outcome="inconclusive"), "inconclusive", ("T-CONF-5",)),
        (case(outcome="inconclusive", target_path=None, path=None), "inconclusive", ("T-CONF-5",)),
        (case(path=facts(fields_complete=False)), "high", ("T-CONF-1",)),  # a header check needs no fields
    ],
)
def test_confidence(given: Case, answer: str, rules: tuple) -> None:
    found = observation_confidence(given)
    assert (found.answer, found.rules) == (answer, rules)
    assert found.reason


@pytest.mark.parametrize(
    ("outcome", "context", "answer", "rules"),
    [
        ("pass", (), "low", ("T-CONF-4", "T-CONF-8")),
        ("issue", ("filled: email",), "high", ("T-CONF-1", "T-CONF-8")),
        ("issue", ("empty in every record: email",), "low", ("T-CONF-4", "T-CONF-8")),  # a filled one may be missing
    ],
)
def test_missing_fields_weaken_only_what_depends_on_them(outcome: str, context: tuple, answer: str, rules: tuple) -> None:
    given = case("disclosure.sensitive_fields", outcome=outcome, context=context, path=facts(fields_complete=False))
    found = observation_confidence(given)
    assert (found.answer, found.rules) == (answer, rules)


@pytest.mark.parametrize(
    ("path", "outcome", "before", "after"),
    [
        (facts(), "issue", "high", "medium"),
        (facts(), "pass", "high", "medium"),
        (facts(status_codes=(200, 500)), "issue", "low", "low"),  # an upper limit, never an improvement
    ],
)
@pytest.mark.parametrize(
    ("baseline", "rule", "reason"),
    [
        ("drift", "T-CONF-9", DRIFT_REASON),
        ("not_completed", "T-CONF-11", UNCHECKED_REASON),
        ("not_run", "T-CONF-11", UNCHECKED_REASON),
    ],
)
def test_baseline_is_the_upper_limit(
    path: PathFacts, outcome: str, before: str, after: str, baseline: str, rule: str, reason: str
) -> None:
    assert observation_confidence(case(path=path, outcome=outcome)).answer == before
    found = observation_confidence(case(path=path, outcome=outcome, baseline=baseline))
    assert (found.answer, found.rules[-1]) == (after, rule)
    assert reason in found.reason


@pytest.mark.parametrize("matches", [True, None])
def test_existence_is_never_confirmed_without_a_difference_from_the_canary(matches: bool | None) -> None:
    claim = case("disclosure.source_map", "the source map can be read by anyone", path=facts(matches_default_response=matches))
    with pytest.raises(RuleMissingError):
        observation_confidence(claim)


# --- 2. impact


def page(target: str, status: int = 200, *, body: bytes = b"<html>", **headers: str) -> Response:
    values = [(name.replace("_", "-"), value) for name, value in headers.items()]
    if not any(name == "content-type" for name, _ in values):
        values.append(("content-type", "text/html"))
    return Response(target, "E-0005", status, values, body=body)


def impacts(response: Response, check_id: str) -> list[tuple[str, tuple[str, ...]]]:
    found = []
    for item in run_checks([response]):
        if item.check_id == check_id and item.outcome == "issue":
            given = case(
                check_id, item.summary, context=tuple(item.context), target_path=response.request_target,
                path=facts(status_codes=(response.status_code,) * 2),
            )  # fmt: skip
            decision = contextual_impact(given)
            found.append((decision.answer, decision.rules))
    return found


def csp(text: str, target: str = "/") -> Response:
    return page(target, content_security_policy=text)


def cors(origin: str, **more: str) -> Response:
    return page("/rest/a", access_control_allow_origin=origin, **more)


def cookie(text: str) -> Response:
    return page("/rest/a", set_cookie=text)


TRACE = b"Error at a (/app/x.js:1:2) at b (/app/y.js:3:4) Express ^4.21"
CREDENTIALS = {"access_control_allow_credentials": "true"}
TWO_ORIGINS = Response("/rest/a", "E-0005", 200, [("access-control-allow-origin", "http://a")] * 2)
OBJECT, BASE, SCRIPT = "csp.object_src", "csp.base_uri", "csp.script_src"


@pytest.mark.parametrize(
    ("response", "check_id", "level", "rules"),
    [
        (page("/rest/a", 500, body=TRACE), "disclosure.stack_trace", "medium", ("T-IMP-3",)),
        (page("/rest/a", 500, body=TRACE), "disclosure.framework_version", "low", ("T-IMP-7",)),
        (page("/"), "csp.present", "medium", ("T-IMP-5",)),
        (page("/", content_security_policy_report_only="default-src 'self'"), "csp.present", "medium", ("T-IMP-5", "T-IMP-41")),
        (page("/profile", 500), "csp.present", "low", ("T-IMP-6",)),
        (page("/about"), "csp.present", "low", ("T-IMP-39",)),
        (page("/"), "headers.referrer_policy", "low", ("T-IMP-9",)),
        (page("/", referrer_policy="unsafe-url"), "headers.referrer_policy", "low", ("T-IMP-37",)),
        (page("/"), "headers.nosniff", "low", ("T-IMP-13",)),
        (page("/"), "headers.frame_protection", "medium", ("T-IMP-14",)),
        (page("/about"), "headers.frame_protection", "low", ("T-IMP-15",)),
        (page("/profile", 500), "headers.frame_protection", "low", ("T-IMP-15",)),
        (page("/"), "headers.permissions_policy", "low", ("T-IMP-16",)),
        (csp("script-src 'unsafe-inline'"), SCRIPT, "medium", ("T-IMP-17",)),
        (csp("script-src 'unsafe-eval'", "/about"), SCRIPT, "low", ("T-IMP-18",)),
        (csp("script-src *"), SCRIPT, "medium", ("T-IMP-17", "T-IMP-35")),
        (csp("script-src http:"), SCRIPT, "medium", ("T-IMP-17", "T-IMP-35")),
        (csp("img-src 'self'"), SCRIPT, "medium", ("T-IMP-35",)),
        (csp("img-src 'self'", "/about"), SCRIPT, "low", ("T-IMP-36",)),
        (csp("script-src 'self'"), OBJECT, "low", ("T-IMP-19",)),
        (csp("object-src *"), OBJECT, "low", ("T-IMP-40",)),
        (csp("script-src 'self'"), BASE, "low", ("T-IMP-19",)),
        (csp("base-uri *"), BASE, "low", ("T-IMP-40",)),
        (cors("*"), "cors.allow_origin", "low", ("T-IMP-10",)),
        (cors("*", **CREDENTIALS), "cors.allow_origin", "low", ("T-IMP-27",)),
        (cors("null", **CREDENTIALS), "cors.allow_origin", "high", ("T-IMP-26",)),
        (cors("null"), "cors.allow_origin", "low", ("T-IMP-33",)),
        (TWO_ORIGINS, "cors.allow_origin", "low", ("T-IMP-34",)),
        (cookie("sid=1"), "cookies.httponly", "medium", ("T-IMP-20",)),
        (cookie("language=1"), "cookies.httponly", "low", ("T-IMP-30",)),
        (cookie("sid=1"), "cookies.samesite", "low", ("T-IMP-21",)),
        (cookie("sid=1; SameSite=None"), "cookies.samesite", "medium", ("T-IMP-31",)),
        (cookie("language=1; SameSite=None; Secure"), "cookies.samesite", "low", ("T-IMP-32",)),
        (cookie("sid=1; Domain=x.example"), "cookies.domain", "low", ("T-IMP-22",)),
        (cookie("sid=1"), "cookies.secure", "low", ("T-IMP-23",)),
        (page("/", server="x/1.2"), "disclosure.server_header", "low", ("T-IMP-24",)),
        (page("/", x_powered_by="Express"), "disclosure.server_header", "low", ("T-IMP-38",)),
    ],
)
def test_impact_of_everything_the_checks_can_report(response: Response, check_id: str, level: str, rules: tuple) -> None:
    assert impacts(response, check_id) == [(level, rules)]


@pytest.mark.parametrize(
    ("check_id", "summary", "level", "rule"),
    [
        ("disclosure.challenge_answer", "challenge answer disclosed with the challenge", "medium", "T-IMP-4"),
        ("disclosure.version_field", "the response has a top-level version field", "low", "T-IMP-8"),
        ("disclosure.cache_control", "a response with sensitive fields has neither no-store", "low", "T-IMP-11"),
        ("disclosure.source_map", "the source map can be read by anyone", "medium", "T-IMP-25"),
    ],
)
def test_impact_of_json_checks(check_id: str, summary: str, level: str, rule: str) -> None:
    found = contextual_impact(case(check_id, summary))
    assert (found.answer, found.rules) == (level, (rule,))


@pytest.mark.parametrize("outcome", ["pass", "inconclusive"])
def test_no_problem_has_no_impact(outcome: str) -> None:
    assert contextual_impact(case(outcome=outcome)).answer == "none"


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("sid", True), ("connect.sid", True), ("authToken", True), ("JSESSIONID", True), ("PHPSESSID", True),
        ("jwt", True), ("XSRF-TOKEN", False), ("csrf_token", False), ("sessionCsrf", False), ("language", False),
        ("author", False), ("inside", False), ("", False),
    ],
)  # fmt: skip
def test_session_cookies_are_recognised_by_name(name: str, expected: bool) -> None:
    assert is_session_cookie(name) is expected


def test_a_cookie_name_cannot_choose_the_rule() -> None:
    """The name comes from the server."""
    (found,) = impacts(cookie("x (SameSite=None) and=1"), "cookies.samesite")
    assert found == ("low", ("T-IMP-21",))


def test_a_reference_to_another_reason_is_written_out() -> None:
    found = contextual_impact(case("disclosure.version_field", "the response has a top-level version field"))
    assert found.reason == IMPACT_RULES["T-IMP-7"][1].rstrip(".")


@pytest.mark.parametrize(
    ("check_id", "summary", "context"),
    [
        ("test.unknown", "x", ()),
        ("cors.allow_origin", "something new", ()),
        ("csp.script_src", "something new", ()),
        ("disclosure.sensitive_fields", "x", ("filled or empty is not known: email",)),
    ],
)
def test_a_case_without_a_rule_raises_and_never_gets_a_default(check_id: str, summary: str, context: tuple) -> None:
    with pytest.raises(RuleMissingError, match="no impact rule"):
        contextual_impact(case(check_id, summary, context=context))


SENSITIVE = "disclosure.sensitive_fields"
CORS_ISSUE = ("cors.allow_origin", "issue", "any origin may read the response")
CACHE_ISSUE = ("disclosure.cache_control", "issue", "a response with sensitive fields has neither no-store")


@pytest.mark.parametrize(
    ("context", "others", "level", "rules"),
    [
        (("filled: email", "empty in every record: token"), (), "high", ("T-IMP-1",)),
        (("empty in every record: token",), (), "medium", ("T-IMP-2",)),
        (("filled: email",), (CORS_ISSUE, CACHE_ISSUE), "high", ("T-IMP-1", "T-IMP-12")),
        (("filled: email",), (CORS_ISSUE,), "high", ("T-IMP-1",)),
        (("filled: email",), (CACHE_ISSUE,), "high", ("T-IMP-1",)),
    ],
)
def test_impact_of_sensitive_fields(context: tuple, others: tuple, level: str, rules: tuple) -> None:
    found = contextual_impact(case(SENSITIVE, "fields", context=context, others=frozenset(others)))
    assert (found.answer, found.rules) == (level, rules)


def test_report_only_is_named_in_the_reason() -> None:
    given = case("csp.present", "only a Report-Only policy is sent; it blocks nothing", target_path="/")
    found = contextual_impact(given)
    assert "no additional layer against XSS. A report-only policy is present but not enforced" in found.reason


# --- 3. status


@pytest.mark.parametrize(
    ("outcome", "confidence", "status", "rule"),
    [
        ("issue", "high", "finding", "T-STAT-1"),
        ("issue", "medium", "potential", "T-STAT-2"),
        ("issue", "low", "potential", "T-STAT-2"),
        ("pass", "low", "pass", "T-STAT-4"),
        ("inconclusive", "inconclusive", "inconclusive", "T-STAT-4"),
    ],
)
def test_status(outcome: str, confidence: str, status: str, rule: str) -> None:
    found = final_status(case(outcome=outcome), confidence)
    assert (found.answer, found.rules) == (status, (rule,))


@pytest.mark.parametrize(
    ("codes", "matches", "status"), [((200,), True, "false_alarm"), ((404,), True, "pass"), ((200,), False, "pass")]
)
def test_only_a_disproved_200_is_a_false_alarm(codes: tuple, matches: bool, status: str) -> None:
    path = facts(status_codes=codes, matches_default_response=matches)
    assert final_status(case("disclosure.source_map", outcome="pass", path=path), "high").answer == status
    assert final_status(case(outcome="pass", path=path), "high").answer == "pass"  # any other check


# --- 4. grouping


def judge(*results: CheckResult, paths: dict[str, PathFacts] | None = None, **options):
    """Every path has two requests of its own, as given in the results."""
    evidence: dict[str, set[str]] = {}
    for item in results:
        for target in item.affected:
            number = sorted({t for r in results for t in r.affected}).index(target)
            evidence[target] = {f"E-{number:02}01", f"E-{number:02}02"}
    known = {target: facts(repeats=frozenset(ids)) for target, ids in evidence.items()} | (paths or {})
    full = [r.model_copy(update={"evidence_ids": sorted(i for t in r.affected for i in evidence[t])}) for r in results]
    return evaluate(full, known, evidence, NOW, **options)


def test_exposed_user_data_is_one_finding_with_contributions() -> None:
    """İdil's example: /rest/memories/."""
    found = judge(
        result(SENSITIVE, "issue", "fields", [MEMORIES_PATH], [], ["filled: email, password, deluxeToken"]),
        result(*CACHE_ISSUE, [MEMORIES_PATH], []),
        result(*CORS_ISSUE, [MEMORIES_PATH, "/api/Products/"], []),
    )
    exposure, origin = found.findings
    assert (exposure.title, exposure.target_path) == ("Unauthenticated exposure of user data", MEMORIES_PATH)
    assert (exposure.observation_confidence, exposure.impact, exposure.status) == ("high", "high", "finding")
    for text in ("without a session", "email, password, deluxeToken", "CORS *", "no-store"):
        assert text in exposure.rationale
    assert "value type (real or hashed) not verified" in exposure.rationale
    assert {"T-CONF-1", "T-IMP-1", "T-IMP-12", "T-IMP-11", "T-STAT-1", "T-GRP-1"} == set(exposure.rule_ids)
    assert [c.evidence_id for c in exposure.contributing] == [["E-0101", "E-0102"]] * 2
    assert exposure.remediation == REMEDIATIONS["T-REM-1"] + "\n\n" + REMEDIATIONS["T-REM-3"]
    # CORS keeps its own finding for the whole site, with every path.
    assert [p.target_path for p in origin.paths] == [MEMORIES_PATH, "/api/Products/"]
    assert "T-GRP-3" in origin.rule_ids


def test_public_data_with_any_origin() -> None:
    """İdil's example: /api/Products/."""
    found = judge(result(*CORS_ISSUE, ["/api/Products/"], []), result(SENSITIVE, "pass", "none", ["/api/Products/"], []))
    origin = found.findings[0]
    assert (origin.observation_confidence, origin.impact, origin.status) == ("high", "low", "finding")
    assert "do not send cookies" in origin.rationale
    assert "no field with a sensitive name" in origin.rationale


def test_the_path_with_the_highest_impact_decides() -> None:
    """İdil's example: no CSP. T-GRP-9: every path keeps its own values."""
    index = facts(status_codes=(200,), repeats=frozenset({"E-0001"}), identical=frozenset({"E-0901"}), sources=())
    (found,) = judge(
        result("csp.present", "issue", "no Content-Security-Policy", ["/", "/profile"], []),
        paths={"/": index, "/profile": facts(status_codes=(500, 500), repeats=frozenset({"E-0101", "E-0102"}))},
    ).findings
    assert (found.target_path, found.observation_confidence, found.impact, found.status) == ("/", "high", "medium", "finding")
    assert "no additional layer against XSS" in found.rationale
    assert [(p.target_path, p.impact) for p in found.paths] == [("/", "medium"), ("/profile", "low")]
    assert {"T-GRP-7", "T-GRP-9"} <= set(found.rule_ids)
    assert "E-0901" in found.evidence_id and "E-0102" in found.evidence_id


def test_with_equal_impact_the_highest_confidence_decides() -> None:
    (found,) = judge(
        result(*CORS_ISSUE, ["/a", "/b"], []), paths={"/a": facts(status_codes=(200, 500), repeats=frozenset({"E-0001"}))}
    ).findings
    assert (found.target_path, found.observation_confidence, found.status) == ("/b", "high", "finding")
    assert [(p.target_path, p.observation_confidence, p.status) for p in found.paths] == [
        ("/a", "low", "potential"),
        ("/b", "high", "finding"),
    ]
    assert "T-GRP-12" in found.rule_ids


def test_error_handling_is_one_finding_and_a_lone_version_another() -> None:
    """İdil's example: stack trace on an unknown /rest path."""
    both, alone = judge(
        result("disclosure.stack_trace", "issue", "trace", ["/rest/unknown"], []),
        result("disclosure.framework_version", "issue", "version", ["/profile", "/rest/unknown"], []),
        denied_with_500={"/profile": {"E-0001"}},
    ).findings
    assert (both.title, both.observation_confidence, both.impact, both.status) == (
        "Verbose error handling", "high", "medium", "finding",
    )  # fmt: skip
    assert "Anyone without a session can trigger it" in both.rationale
    assert [p.check_id for p in both.paths] == ["disclosure.stack_trace", "disclosure.framework_version"]
    assert [(c.target_path, c.evidence_id) for c in both.contributing] == [("/profile", ["E-0001"])]
    assert {"T-GRP-4", "T-GRP-6"} <= set(both.rule_ids)
    assert ([p.target_path for p in alone.paths], alone.impact) == (["/profile"], "low")
    assert "T-GRP-5" in alone.rule_ids


def test_sensitive_fields_are_one_finding_per_path() -> None:
    context = ["filled: email"]
    found = judge(
        result(SENSITIVE, "issue", "fields", [CONFIGURATION_PATH, "/rest/a", "/rest/b"], [], context),
        result(*CACHE_ISSUE, ["/rest/a"], []),
    ).findings
    assert [(f.target_path, len(f.contributing)) for f in found] == [(CONFIGURATION_PATH, 0), ("/rest/a", 1), ("/rest/b", 0)]
    assert [next(r for r in f.rule_ids if "GRP" in r) for f in found] == ["T-GRP-2", "T-GRP-10", "T-GRP-10"]
    assert found[0].remediation == REMEDIATIONS["T-REM-2"]


def test_everything_else_is_one_finding_per_problem() -> None:
    found = judge(
        result("headers.nosniff", "issue", "no X-Content-Type-Options", ["/a"], []),
        result("headers.nosniff", "issue", "X-Content-Type-Options has no valid value", ["/b"], []),
        result("headers.permissions_policy", "issue", "no Permissions-Policy", ["/a"], []),
    ).findings
    assert [(f.title, len(f.paths)) for f in found] == [("No nosniff", 2), ("No Permissions-Policy", 1)]
    assert all("T-GRP-11" in f.rule_ids for f in found)


def test_passes_with_different_confidence_are_not_mixed() -> None:
    found = judge(
        result("headers.nosniff", "pass", "ok", ["/a", "/b"], []), paths={"/a": facts(repeats=frozenset({"E-0001"}))}
    ).findings
    assert [(f.status, f.observation_confidence, f.target_path, f.remediation) for f in found] == [
        ("pass", "medium", "/a", ""),
        ("pass", "high", "/b", ""),
    ]


def test_nothing_is_dropped_without_a_rule() -> None:
    found = judge(
        result("test.unknown", "issue", "new", ["/a"], []),
        result("headers.hsts", "not_applicable", "HTTP only", ["/a"], []),
        denied_with_500={"/a": {"E-0001"}},
    )
    assert found.findings == []
    assert [(n.check_id, n.target_path) for n in found.without_rule] == [("test.unknown", "/a"), ("T-GRP-6", "/a")]
    assert [r.check_id for r in found.not_applicable] == ["headers.hsts"]


def test_approved_path_with_the_default_response_is_a_false_alarm() -> None:
    nothing = result("headers.nosniff", "pass", "ok", ["/a", "/b", "/canary", "/d"], [])
    default = {"matches_default_response": True}
    paths = {
        "/a": facts(**default, repeats=frozenset({"E-0001", "E-0002"})),
        "/b": facts(**default, status_codes=(500, 500)),
        "/canary": facts(**default, sources=()),
        "/d": facts(),
    }
    alarms = [f for f in judge(nothing, paths=paths).findings if f.status == "false_alarm"]
    assert [(f.target_path, f.observation_confidence, f.impact, f.evidence_id) for f in alarms] == [
        ("/a", "high", "none", ["E-0001", "E-0002"])
    ]


@pytest.mark.parametrize("baseline", ["drift", "not_completed"])
def test_without_a_stable_baseline_no_problem_is_a_finding(baseline: str) -> None:
    found = judge(result(*CORS_ISSUE, ["/a"], []), result("headers.nosniff", "pass", "ok", ["/a"], []), baseline=baseline)
    assert [(f.status, f.observation_confidence) for f in found.findings] == [("potential", "medium"), ("pass", "medium")]


# --- structure


def test_every_judgement_has_rules_and_a_reason_for_each_step() -> None:
    found = assess(case())
    assert found.rule_ids == ["T-CONF-1", "T-IMP-13", "T-STAT-1"]
    assert re.fullmatch(r"Confidence high: .+\. Impact low: .+\. Status finding: .+\.", found.rationale)
    assert (found.source, found.evidence_id) == ([SOURCE], list(IDS))
    for missing in ({"rule_ids": []}, {"rationale": ""}):
        with pytest.raises(ValidationError):
            type(found)(**(found.model_dump() | missing))


def test_each_path_becomes_a_case_with_its_own_evidence() -> None:
    known = {"/": facts(sources=()), "/rest/a": facts()}
    cases = build_cases(
        [result("a", "issue", "s", ["/", "/rest/a"], ["E-0002", *IDS], [f"/: {INFERRED_INDEX_HEADERS}", "x"])],
        known,
        {"/": {"E-0002"}, "/rest/a": {*IDS, "E-0009"}},
    )
    assert [(c.target_path, c.evidence_ids, c.path, len(c.context)) for c in cases] == [
        ("/", ("E-0002",), known["/"], 2),
        ("/rest/a", IDS, known["/rest/a"], 1),  # the note about "/" says nothing about this path
    ]


@pytest.mark.parametrize("evidence", [{}, {"/rest/a": set()}, {"/rest/a": {"E-0009"}}])
def test_path_without_its_own_evidence_is_an_error(evidence: dict) -> None:
    with pytest.raises(ValueError, match="no evidence for /rest/a"):
        build_cases([result("a", "issue", "s", ["/rest/a"], ["E-0002"])], {"/rest/a": facts()}, evidence)


def test_path_without_facts_is_an_error() -> None:
    with pytest.raises(ValueError, match="no evidence for /rest/a"):
        build_cases([result("a", "issue", "s", ["/rest/a"], ["E-0002"])], {}, {"/rest/a": {"E-0002"}})


def test_result_without_paths_is_kept() -> None:
    (only,) = build_cases([result("cookies.secure", "inconclusive", "s", [], [])], {}, {})
    assert (only.outcome, only.target_path, only.evidence_ids) == ("inconclusive", None, ())


def test_results_that_differ_only_in_context_confirm_each_other() -> None:
    cases = build_cases(
        [result("a", "issue", "s", ["/x"], [i], [c]) for i, c in zip(IDS, ("one", "two"), strict=True)],
        {"/x": facts()},
        {"/x": set(IDS)},
    )
    assert [(c.context, c.evidence_ids, c.seen_in) for c in cases] == [(("one", "two"), IDS, set(IDS))]


def test_others_name_only_results_on_the_same_path() -> None:
    results = [
        result("a", "issue", "s", ["/x", "/y"], ["E-0001", "E-0002"]),
        result("b", "pass", "s", ["/x"], ["E-0001"]),
    ]
    cases = build_cases(results, {"/x": facts(), "/y": facts()}, {"/x": {"E-0001"}, "/y": {"E-0002"}})
    assert [c.others for c in cases] == [{("b", "pass", "s")}, frozenset(), {("a", "issue", "s")}]
