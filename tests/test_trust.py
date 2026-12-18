"""Tests for the trust engine. The rules come from docs/trust-rules.md; the tests use the same rule IDs."""

import json
import re
from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import ValidationError

from ghostmap.checks import run_checks
from ghostmap.checks.base import Response
from ghostmap.checks.legacy import with_message
from ghostmap.i18n import load
from ghostmap.models import CheckResult, Message, SourceLocation
from ghostmap.trust import (
    CONFIGURATION_PATH,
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
    weak_password_hashing,
)
from ghostmap.trust_texts import CODE_EXAMPLES, IMPACT_LEVELS, REMEDIATION_PARTS, SAME_REASON

ROOT = Path(__file__).resolve().parents[1]
DOCUMENT = (ROOT / "docs" / "trust-rules.md").read_text(encoding="utf-8")
NOW = datetime(2026, 1, 1, tzinfo=UTC)
SOURCE = SourceLocation(file_url="http://127.0.0.1:3000/main.js", offset=7)
IDS = ("E-0005", "E-0006")
EN = load("en")


def facts(**changes) -> PathFacts:
    return PathFacts(**({"status_codes": (200, 200), "repeats": frozenset(IDS), "sources": (SOURCE,)} | changes))


def message(key: str, **params) -> Message:
    return Message(key=key, params=params)


def filled(*names: str) -> Message:
    return message("note.fields_filled", fields=list(names))


def empty(*names: str) -> Message:
    return message("note.fields_empty", fields=list(names))


def case(check_id: str = "headers.nosniff", key: str = "check.headers.nosniff_missing", **changes) -> Case:
    values = {
        "check_id": check_id, "outcome": "issue", "message": message(key), "notes": (), "target_path": "/rest/a",
        "evidence_ids": IDS, "path": facts(), "seen_in": frozenset(IDS),
    }  # fmt: skip
    return Case(**(values | changes))


def result(check_id: str, outcome: str, key: str, affected: list[str], ids: list[str], notes=()) -> CheckResult:
    return CheckResult(
        check_id=check_id, outcome=outcome, summary="", affected=affected, evidence_ids=ids, message=message(key), notes=list(notes)
    )


def english(messages) -> str:
    return " ".join(EN.text(item) for item in messages)


# --- the document is the source


def table_rows(prefix: str) -> list[list[str]]:
    lines = [line for line in DOCUMENT.splitlines() if line.startswith(f"| {prefix}")]
    return [[cell.strip() for cell in line.strip("|").split(" | ")] for line in lines]


def test_impact_levels_and_reasons_are_those_of_the_document() -> None:
    rows = {rule: (level, reason) for rule, _, level, reason, _ in table_rows("T-IMP-")}
    assert len(rows) == 45
    assert {rule: level for rule, (level, _) in rows.items() if level in {"high", "medium", "low", "none"}} == IMPACT_LEVELS
    assert {r: m[1] for r, (_, text) in rows.items() if (m := re.fullmatch(r"As (T-IMP-\d+)\.", text))} == SAME_REASON
    # T-IMP-29 is a definition; the reason of T-IMP-23 is an instruction for the rationale.
    assert "target is served over HTTP" in rows["T-IMP-23"][1] and "target is served over HTTP" in EN.messages["impact.T-IMP-23"]
    written = {f"impact.{rule}": text for rule, (_, text) in rows.items() if rule not in {*SAME_REASON, "T-IMP-23", "T-IMP-29"}}
    stored = {key: text for key, text in EN.messages.items() if key.startswith("impact.") and key != "impact.T-IMP-23"}
    assert written == stored


LABELS = {
    "principle": "**Principle:** ", "example": "**Example (Express/Node):** ", "note": "**Note on styles:** ",
    "warning": "**Warning:** ", "example_general": "**Example:** ", "limit": "**Note:** ",
}  # fmt: skip


def test_remediation_texts_are_those_of_the_document() -> None:
    sections = re.findall(r"### (T-REM-\d+): .*?\n\n(.*?)(?=\n\n### |\n\n## )", DOCUMENT, re.DOTALL)
    assert [rule for rule, _ in sections] == list(REMEDIATION_PARTS)
    for rule, written in sections:
        stored = []
        for part in REMEDIATION_PARTS[rule]:
            if part == "code":
                if "example" not in REMEDIATION_PARTS[rule]:
                    stored.append(LABELS["example"])
                stored.append(f"```js\n{CODE_EXAMPLES[rule]}\n```")
                assert stored[-1] in written  # line breaks of code count
            else:
                stored.append(LABELS[part] + EN.messages[f"remediation.{rule}.{part}"])
        assert " ".join(written.split()) == " ".join(" ".join(stored).split())


def test_code_and_document_have_the_same_rule_ids() -> None:
    names = ("trust.py", "trust_texts.py", "i18n/en.json")
    code = "".join((ROOT / "src" / "ghostmap" / name).read_text(encoding="utf-8") for name in names)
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
        (case(notes=(message("note.index_headers_inferred", path="/rest/a"),)), "medium", ("T-CONF-3",)),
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
    assert english(found.reasons)


@pytest.mark.parametrize(
    ("outcome", "notes", "answer", "rules"),
    [
        ("pass", (), "low", ("T-CONF-4", "T-CONF-8")),
        ("issue", (filled("email"),), "high", ("T-CONF-1", "T-CONF-8")),
        ("issue", (empty("email"),), "low", ("T-CONF-4", "T-CONF-8")),  # a filled one may be missing
    ],
)
def test_missing_fields_weaken_only_what_depends_on_them(outcome: str, notes: tuple, answer: str, rules: tuple) -> None:
    given = case("disclosure.sensitive_fields", outcome=outcome, notes=notes, path=facts(fields_complete=False))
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
        ("drift", "T-CONF-9", "Baseline drift: measurement conditions changed"),
        ("not_completed", "T-CONF-11", "Baseline could not be checked at the end of the run"),
        ("not_run", "T-CONF-11", "Baseline could not be checked at the end of the run"),
    ],
)
def test_baseline_is_the_upper_limit(
    path: PathFacts, outcome: str, before: str, after: str, baseline: str, rule: str, reason: str
) -> None:
    assert observation_confidence(case(path=path, outcome=outcome)).answer == before
    found = observation_confidence(case(path=path, outcome=outcome, baseline=baseline))
    assert (found.answer, found.rules[-1]) == (after, rule)
    assert reason in english(found.reasons)


@pytest.mark.parametrize("matches", [True, None])
def test_existence_is_never_confirmed_without_a_difference_from_the_canary(matches: bool | None) -> None:
    claim = case("disclosure.source_map", "check.disclosure.source_map_readable", path=facts(matches_default_response=matches))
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
                check_id, message=item.message, notes=tuple(item.notes), target_path=response.request_target,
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
    ("check_id", "key", "level", "rule"),
    [
        ("disclosure.challenge_answer", "check.disclosure.challenge_answer", "medium", "T-IMP-4"),
        ("disclosure.version_field", "check.disclosure.version_field", "low", "T-IMP-8"),
        ("disclosure.cache_control", "check.disclosure.cache_unprotected", "low", "T-IMP-11"),
        ("disclosure.source_map", "check.disclosure.source_map_readable", "medium", "T-IMP-25"),
    ],
)
def test_impact_of_json_checks(check_id: str, key: str, level: str, rule: str) -> None:
    found = contextual_impact(case(check_id, key))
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
    found = contextual_impact(case("disclosure.version_field", "check.disclosure.version_field"))
    assert [item.key for item in found.reasons] == ["impact.T-IMP-7"]


@pytest.mark.parametrize(
    ("check_id", "key", "notes"),
    [
        ("test.unknown", "x", ()),
        ("cors.allow_origin", "check.cors.something_new", ()),
        ("csp.script_src", "check.csp.something_new", ()),
        (
            "disclosure.sensitive_fields",
            "check.disclosure.sensitive_fields",
            (message("note.fields_unknown", fields=["email"]),),
        ),
    ],
)
def test_a_case_without_a_rule_raises_and_never_gets_a_default(check_id: str, key: str, notes: tuple) -> None:
    with pytest.raises(RuleMissingError, match="norule.no_impact_rule"):
        contextual_impact(case(check_id, key, notes=notes))


def test_the_wording_of_the_evidence_does_not_matter() -> None:
    """Rules used to look for words in the English text (before D24)."""
    item = result("cors.allow_origin", "issue", "check.cors.any_origin", ["/a"], list(IDS))
    changed = item.model_copy(update={"summary": "'null' is allowed, together", "context": ["filled: email"]})
    for given in (item, changed):
        (only,) = build_cases([given], {"/a": facts()}, {"/a": set(IDS)})
        assert contextual_impact(only).rules == ("T-IMP-10",)


SENSITIVE = "disclosure.sensitive_fields"
FIELDS = "check.disclosure.sensitive_fields"
CORS_ISSUE = ("cors.allow_origin", "issue", "check.cors.any_origin")
CACHE_ISSUE = ("disclosure.cache_control", "issue", "check.disclosure.cache_unprotected")


@pytest.mark.parametrize(
    ("notes", "others", "level", "rules"),
    [
        ((filled("email"), empty("token")), (), "high", ("T-IMP-1",)),
        ((empty("token"),), (), "medium", ("T-IMP-2",)),
        ((filled("email"),), (CORS_ISSUE, CACHE_ISSUE), "high", ("T-IMP-1", "T-IMP-12")),
        ((filled("email"),), (CORS_ISSUE,), "high", ("T-IMP-1",)),
        ((filled("email"),), (CACHE_ISSUE,), "high", ("T-IMP-1",)),
    ],
)
def test_impact_of_sensitive_fields(notes: tuple, others: tuple, level: str, rules: tuple) -> None:
    found = contextual_impact(case(SENSITIVE, FIELDS, notes=notes, others=frozenset(others)))
    assert (found.answer, found.rules) == (level, rules)


def test_report_only_is_named_in_the_reason() -> None:
    found = contextual_impact(case("csp.present", "check.csp.report_only", target_path="/"))
    assert "no additional layer against XSS. A report-only policy is present but not enforced" in english(found.reasons)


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
        result(SENSITIVE, "issue", FIELDS, [MEMORIES_PATH], [], [filled("data[].User.email", "data[].User.password", "deluxeToken")]),
        result(*CACHE_ISSUE, [MEMORIES_PATH], []),
        result(*CORS_ISSUE, [MEMORIES_PATH, "/api/Products/"], []),
    )
    exposure, origin = found.findings
    assert (exposure.title.key, exposure.target_path) == ("finding.user_data.title", MEMORIES_PATH)
    assert exposure.description.params == {"fields": ["deluxeToken", "email", "password"]}
    assert (exposure.observation_confidence, exposure.impact, exposure.status) == ("high", "high", "finding")
    why = english(exposure.rationale.impact)
    for text in ("without a session", "data[].User.email", "deluxeToken", "CORS `*`", "no-store"):
        assert text in why
    assert "hash" not in why  # no shape was recorded for the password field
    assert {"T-CONF-1", "T-IMP-1", "T-IMP-12", "T-IMP-11", "T-STAT-1", "T-GRP-1"} == set(exposure.rule_ids)
    assert [c.evidence_id for c in exposure.contributing] == [["E-0101", "E-0102"]] * 2
    assert exposure.remediation == ["T-REM-1", "T-REM-3"]
    # CORS keeps its own finding for the whole site, with every path.
    assert [p.target_path for p in origin.paths] == [MEMORIES_PATH, "/api/Products/"]
    assert "T-GRP-3" in origin.rule_ids


def test_public_data_with_any_origin() -> None:
    """İdil's example: /api/Products/."""
    found = judge(result(*CORS_ISSUE, ["/api/Products/"], []), result(SENSITIVE, "pass", "check.disclosure.no_sensitive_fields", ["/api/Products/"], []))
    origin = found.findings[0]
    assert (origin.observation_confidence, origin.impact, origin.status) == ("high", "low", "finding")
    why = english(origin.rationale.impact)
    assert "do not send cookies" in why and "no field with a sensitive name" in why


def test_the_path_with_the_highest_impact_decides() -> None:
    """İdil's example: no CSP. T-GRP-9: every path keeps its own values."""
    index = facts(status_codes=(200,), repeats=frozenset({"E-0001"}), identical=frozenset({"E-0901"}), sources=())
    (found,) = judge(
        result("csp.present", "issue", "check.csp.missing", ["/", "/profile"], []),
        paths={"/": index, "/profile": facts(status_codes=(500, 500), repeats=frozenset({"E-0101", "E-0102"}))},
    ).findings
    assert (found.target_path, found.observation_confidence, found.impact, found.status) == ("/", "high", "medium", "finding")
    assert "no additional layer against XSS" in english(found.rationale.impact)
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
        result("disclosure.stack_trace", "issue", "check.disclosure.stack_trace", ["/rest/unknown"], []),
        result("disclosure.framework_version", "issue", "check.disclosure.framework_version", ["/profile", "/rest/unknown"], []),
        denied_with_500={"/profile": {"E-0001"}},
    ).findings
    assert (both.title.key, both.observation_confidence, both.impact, both.status) == (
        "finding.verbose_errors.title", "high", "medium", "finding",
    )  # fmt: skip
    assert "Anyone without a session can trigger it" in english(both.rationale.impact)
    assert [p.check_id for p in both.paths] == ["disclosure.stack_trace", "disclosure.framework_version"]
    assert [(c.target_path, c.evidence_id) for c in both.contributing] == [("/profile", ["E-0001"])]
    assert {"T-GRP-4", "T-GRP-6"} <= set(both.rule_ids)
    assert ([p.target_path for p in alone.paths], alone.impact) == (["/profile"], "low")
    assert "T-GRP-5" in alone.rule_ids


def test_sensitive_fields_are_one_finding_per_path() -> None:
    found = judge(
        result(SENSITIVE, "issue", FIELDS, [CONFIGURATION_PATH, "/rest/a", "/rest/b"], [], [filled("email")]),
        result(*CACHE_ISSUE, ["/rest/a"], []),
    ).findings
    assert [(f.target_path, len(f.contributing)) for f in found] == [(CONFIGURATION_PATH, 0), ("/rest/a", 1), ("/rest/b", 0)]
    assert [next(r for r in f.rule_ids if "GRP" in r) for f in found] == ["T-GRP-2", "T-GRP-10", "T-GRP-10"]
    assert found[0].remediation == ["T-REM-2"]
    assert [f.title.key.split(".")[1] for f in found] == ["security_answers", "sensitive_fields", "sensitive_fields"]


@pytest.mark.parametrize("path", [MEMORIES_PATH, CONFIGURATION_PATH, "/rest/a"])
def test_a_finding_never_claims_filled_fields_that_were_not_seen(path: str) -> None:
    (found,) = judge(result(SENSITIVE, "issue", FIELDS, [path], [], [empty("email")])).findings
    assert (found.title.key, found.impact) == ("finding.empty_sensitive_fields.title", "medium")


def test_everything_else_is_one_finding_per_problem() -> None:
    found = judge(
        result("headers.nosniff", "issue", "check.headers.nosniff_missing", ["/a"], []),
        result("headers.nosniff", "issue", "check.headers.nosniff_invalid", ["/b"], []),
        result("headers.permissions_policy", "issue", "check.headers.permissions_missing", ["/a"], []),
    ).findings
    assert [(f.title.key, len(f.paths)) for f in found] == [
        ("finding.no_nosniff.title", 2),
        ("finding.no_permissions_policy.title", 1),
    ]
    assert all("T-GRP-11" in f.rule_ids for f in found)


def test_passes_with_different_confidence_are_not_mixed() -> None:
    found = judge(
        result("headers.nosniff", "pass", "ok", ["/a", "/b"], []), paths={"/a": facts(repeats=frozenset({"E-0001"}))}
    ).findings
    assert [(f.status, f.observation_confidence, f.target_path, f.remediation) for f in found] == [
        ("pass", "medium", "/a", []),
        ("pass", "high", "/b", []),
    ]


def test_nothing_is_dropped_without_a_rule() -> None:
    found = judge(
        result("test.unknown", "issue", "new", ["/a"], []),
        result("headers.hsts", "not_applicable", "HTTP only", ["/a"], []),
        denied_with_500={"/a": {"E-0001"}},
    )
    assert found.findings == []
    assert [(n.check_id, n.target_path) for n in found.without_rule] == [("test.unknown", "/a"), ("T-GRP-6", "/a")]
    assert [n.reason.key for n in found.without_rule] == ["norule.no_impact_rule", "norule.no_finding"]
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
    assert (found.source, found.evidence_id) == ([SOURCE], list(IDS))
    for missing in ({"rule_ids": []}, {"rationale": {"confidence": [], "impact": [], "status": []}}):
        with pytest.raises(ValidationError):
            type(found)(**(found.model_dump() | missing))


INFERRED = message("note.index_headers_inferred", path="/")


def test_each_path_becomes_a_case_with_its_own_evidence() -> None:
    known = {"/": facts(sources=()), "/rest/a": facts()}
    cases = build_cases(
        [result("a", "issue", "s", ["/", "/rest/a"], ["E-0002", *IDS], [INFERRED, message("x")])],
        known,
        {"/": {"E-0002"}, "/rest/a": {*IDS, "E-0009"}},
    )
    assert [(c.target_path, c.evidence_ids, c.path, len(c.notes)) for c in cases] == [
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


def test_results_with_the_same_key_but_other_values_do_not_confirm_each_other() -> None:
    """Two different weak sources in two attempts are two results, not one that was seen twice (T-CONF-3)."""
    key = "check.csp.object_weak"
    results = [
        result("csp.object_src", "issue", key, ["/rest/a"], [evidence_id]).model_copy(
            update={"message": message(key, sources=[value])}
        )
        for evidence_id, value in zip(IDS, ("*", "https:"), strict=True)
    ]
    cases = build_cases(results, {"/rest/a": facts()}, {"/rest/a": IDS})
    assert [c.seen_in for c in cases] == [frozenset({IDS[0]}), frozenset({IDS[1]})]
    assert {observation_confidence(c).answer for c in cases} == {"medium"}


def test_results_that_differ_only_in_notes_confirm_each_other() -> None:
    cases = build_cases(
        [result("a", "issue", "s", ["/x"], [i], [message(c)]) for i, c in zip(IDS, ("one", "two"), strict=True)],
        {"/x": facts()},
        {"/x": set(IDS)},
    )
    assert [([n.key for n in c.notes], c.evidence_ids, c.seen_in) for c in cases] == [(["one", "two"], IDS, set(IDS))]


def test_others_name_only_results_on_the_same_path() -> None:
    results = [
        result("a", "issue", "s", ["/x", "/y"], ["E-0001", "E-0002"]),
        result("b", "pass", "s", ["/x"], ["E-0001"]),
    ]
    cases = build_cases(results, {"/x": facts(), "/y": facts()}, {"/x": {"E-0001"}, "/y": {"E-0002"}})
    assert [c.others for c in cases] == [{("b", "pass", "s")}, frozenset(), {("a", "issue", "s")}]


def test_result_without_a_key_is_an_error() -> None:
    given = result("a", "issue", "s", ["/x"], ["E-0001"]).model_copy(update={"message": None})
    with pytest.raises(ValueError, match="no message key"):
        build_cases([given], {"/x": facts()}, {"/x": {"E-0001"}})


# --- trial-2


def test_trial_2_is_judged_as_before_the_message_keys() -> None:
    """All 317 cases of a real run, frozen before D24 (confidence, impact, status, rule IDs)."""
    stored = json.loads((ROOT / "tests" / "fixtures" / "trial2_judgements.json").read_text(encoding="utf-8"))
    results = [with_message(CheckResult(**item)) for item in stored["results"]]
    known = {
        target: PathFacts(
            **{name: value for name, value in item.items() if name not in ("status_codes", "repeats", "identical")},
            status_codes=tuple(item["status_codes"]),
            repeats=frozenset(item["repeats"]),
            identical=frozenset(item["identical"]),
        )
        for target, item in stored["facts"].items()
    }
    cases = []
    for given in build_cases([r for r in results if r.outcome != "not_applicable"], known, stored["evidence"]):
        j = assess(given)
        values = [j.observation_confidence, j.impact, j.status, j.rule_ids]
        cases.append([given.check_id, given.outcome, given.target_path, *values])
    for item in results:
        if item.outcome == "not_applicable":
            cases += [[item.check_id, item.outcome, target, None, None, None, []] for target in item.affected]
    assert len(cases) == 317
    assert cases == stored["expected_cases"]

    found = evaluate(results, known, stored["evidence"], NOW, denied_with_500=stored["denied_with_500"])
    assert found.without_rule == []
    assert [
        [
            f.check_id, f.target_path, f.observation_confidence, f.impact, f.status, f.rule_ids, len(f.paths),
            len(f.contributing), f.evidence_id,
        ]
        for f in found.findings
    ] == stored["expected_findings"]  # fmt: skip


# --- weak password hashing (D32, T-CONF-12, T-IMP-44, T-GRP-13)


def _row(field: str, *shapes: str) -> Message:
    return Message(key="note.field_row.filled", params={"field": field, "shapes": list(shapes)})


@pytest.mark.parametrize(
    ("row", "weak"),
    [
        (_row("data[].password", "hex_hash_md5_like"), True),
        (_row("data[].User.password", "hex_hash_sha1_like", "other"), True),
        (_row("data[].password", "bcrypt_like"), False),
        (_row("data[].password", "hex_hash_sha256_like"), False),
        (_row("data[].password", "not_recorded"), False),
        (_row("data[].token", "hex_hash_md5_like"), False),  # not a password field
        (_row("data[].passwd", "hex_hash_md5_like"), True),
        (_row("data[].PASSWD", "hex_hash_sha1_like"), True),
        (_row("data[].userPwd", "hex_hash_md5_like"), True),
        (_row("data[].PWD", "hex_hash_md5_like"), True),
        (_row("data[].pwdHint", "hex_hash_md5_like"), True),  # pwd is a word of the last part
        (_row("data[].password.history", "hex_hash_md5_like"), False),  # only the last part counts
        (_row("data[].pwdx", "hex_hash_md5_like"), False),  # a different word
    ],
)
def test_weak_password_hashing_is_observed(row: Message, weak: bool) -> None:
    assert bool(weak_password_hashing(case(SENSITIVE, FIELDS, notes=(filled("password"), row)))) is weak


def test_weak_password_hashing_does_not_change_the_impact_of_the_exposure() -> None:
    """T-GRP-13: it is a finding of its own; the exposed fields keep their impact."""
    plain = contextual_impact(case(SENSITIVE, FIELDS, notes=(filled("password"),)))
    weak = contextual_impact(case(SENSITIVE, FIELDS, notes=(filled("password"), _row("password", "hex_hash_md5_like"))))
    assert (weak.answer, weak.rules) == (plain.answer, plain.rules)


def _weak_hashing(target: str, *rows: Message, **changes):
    notes = [message("note.fields_filled", fields=["data[].email", "data[].password"]), *rows]
    return judge(result(SENSITIVE, "issue", FIELDS, [target], [], notes), **changes)


def test_weak_password_hashing_is_its_own_finding_linked_to_the_exposure() -> None:
    found = _weak_hashing(MEMORIES_PATH, _row("data[].password", "hex_hash_md5_like"), _row("data[].email", "email"))
    (weak,) = [f for f in found.findings if f.check_id == "disclosure.weak_password_hashing"]
    (exposed,) = [f for f in found.findings if f.check_id == SENSITIVE]
    assert weak.target_path == MEMORIES_PATH and weak.title.key == "finding.weak_password_hashing.title"
    assert weak.description.params == {"fields": ["data[].password"]}
    # T-CONF-12 even with two equal requests; T-IMP-44; always potential (T-STAT-2).
    assert (weak.observation_confidence, weak.impact, weak.status) == ("medium", "medium", "potential")
    assert ["T-CONF-12", "T-IMP-44", "T-STAT-2", "T-GRP-13"] == [r for r in weak.rule_ids if r in {"T-CONF-12", "T-IMP-44", "T-STAT-2", "T-GRP-13"}]
    assert [m.key for m in weak.rationale.status] == ["status.assumed_password_hash"]
    assert weak.remediation == ["T-REM-16"]
    # Only the password rows go with it, never the e-mail row.
    assert [m.params["field"] for m in weak.evidence_summary if m.key == "note.field_row.filled"] == ["data[].password"]
    assert [(r.title.key, r.target_path) for r in weak.related] == [(exposed.title.key, MEMORIES_PATH)]
    assert [(r.title.key, r.target_path) for r in exposed.related] == [(weak.title.key, MEMORIES_PATH)]
    assert exposed.impact == "high" and "T-REM-16" not in exposed.remediation


@pytest.mark.parametrize(
    ("rows", "sentences"),
    [
        ([_row("data[].password", "hex_hash_md5_like")], ["rationale.password_looks_hashed.md5"]),
        ([_row("data[].pwd", "hex_hash_sha1_like")], ["rationale.password_looks_hashed.sha1"]),
        ([_row("data[].password", "hex_hash_md5_like", "hex_hash_sha1_like")],
         ["rationale.password_looks_hashed.md5", "rationale.password_looks_hashed.sha1"]),
        ([_row("data[].password", "bcrypt_like")], []),
        ([_row("data[].securityAnswer", "hex_hash_md5_like")], []),  # not a password field: never the note
        ([], []),
    ],
)  # fmt: skip
def test_the_hash_note_is_only_for_password_fields(rows: list[Message], sentences: list[str]) -> None:
    decided = contextual_impact(case(SENSITIVE, FIELDS, notes=(filled("data[].password"), *rows)))
    assert [m.key for m in decided.reasons if m.key.startswith("rationale.password_looks_hashed")] == sentences
    assert "not verified" not in english(m for m in decided.reasons if not m.key.startswith("rationale.password_looks"))


def test_weak_password_hashing_is_one_finding_per_path() -> None:
    found = judge(
        result(SENSITIVE, "issue", FIELDS, ["/rest/a", "/rest/b"], [], [filled("password"), _row("password", "hex_hash_sha1_like")])
    )
    weak = [f for f in found.findings if f.check_id == "disclosure.weak_password_hashing"]
    assert sorted(f.target_path for f in weak) == ["/rest/a", "/rest/b"]
    assert all(len(f.paths) == 1 and len(f.related) == 1 for f in weak)


@pytest.mark.parametrize("shape", ["bcrypt_like", "hex_hash_sha256_like", "not_recorded"])
def test_no_weak_hashing_finding_without_a_weak_shape(shape: str) -> None:
    found = _weak_hashing(MEMORIES_PATH, _row("data[].password", shape))
    assert not [f for f in found.findings if f.check_id == "disclosure.weak_password_hashing"]
    assert all(not f.related for f in found.findings)


def test_weak_hashing_without_a_filled_exposure_is_not_derived() -> None:
    """The observation needs an issue of the sensitive-field check: a pass never becomes a finding."""
    found = judge(result(SENSITIVE, "pass", "check.disclosure.no_sensitive_fields", [MEMORIES_PATH], [], [_row("password", "hex_hash_md5_like")]))
    assert not [f for f in found.findings if f.check_id == "disclosure.weak_password_hashing"]


# --- directory listing (T-IMP-42, T-IMP-43, T-GRP-14, T-REM-15)

LISTING = "disclosure.directory_listing"


def _listing(sensitive: int) -> list[Message]:
    return [message("note.listing_count", count=3, sensitive=sensitive)]


@pytest.mark.parametrize(("sensitive", "impact", "rule"), [(0, "medium", "T-IMP-42"), (1, "high", "T-IMP-43"), (2, "high", "T-IMP-43")])
def test_directory_listing_impact(sensitive: int, impact: str, rule: str) -> None:
    decided = contextual_impact(case(LISTING, "check.disclosure.directory_listing", notes=tuple(_listing(sensitive))))
    assert (decided.answer, decided.rules) == (impact, (rule,))


def test_directory_listing_without_a_count_is_medium() -> None:
    assert contextual_impact(case(LISTING, "check.disclosure.directory_listing")).answer == "medium"


@pytest.mark.parametrize(("confidence", "status"), [("high", "finding"), ("medium", "potential"), ("low", "potential")])
def test_directory_listing_status_notes_that_contents_were_not_requested(confidence: str, status: str) -> None:
    decided = final_status(case(LISTING, "check.disclosure.directory_listing"), confidence)
    assert decided.answer == status and decided.reasons[-1].key == "status.contents_not_requested"


def test_directory_listing_is_one_finding_per_folder() -> None:
    found = judge(result(LISTING, "issue", "check.disclosure.directory_listing", ["/ftp/", "/public/"], [], _listing(0)))
    listed = [f for f in found.findings if f.check_id == LISTING]
    assert sorted(f.target_path for f in listed) == ["/ftp/", "/public/"]
    assert all(f.remediation == ["T-REM-15"] and "T-GRP-14" in f.rule_ids for f in listed)
    assert not found.without_rule




@pytest.mark.parametrize(
    ("rows", "key"),
    [
        ([_row("data[].password", "hex_hash_md5_like")], "finding.user_data.description"),
        ([_row("data[].email", "email"), _row("data[].password", "not_recorded")], "finding.user_data.description"),
        ([_row("data[].password", "not_recorded")], "finding.user_data.description_without_shapes"),
        ([_row("data[].password", "no_text_value")], "finding.user_data.description_without_shapes"),
        ([], "finding.user_data.description_without_shapes"),  # evidence from before D32
        ([Message(key="note.field_row.empty", params={"field": "data[].totpSecret"}), _row("data[].password", "not_recorded")],
         "finding.user_data.description_without_shapes"),  # an empty row has no shape
    ],
)  # fmt: skip
def test_the_user_data_description_mentions_shapes_only_when_they_were_recorded(rows: list[Message], key: str) -> None:
    found = judge(result(SENSITIVE, "issue", FIELDS, [MEMORIES_PATH], [], [filled("data[].password"), *rows]))
    (exposed,) = [f for f in found.findings if f.check_id == SENSITIVE]
    assert exposed.description.key == key and exposed.description.params == {"fields": ["password"]}
    text = EN.text(exposed.description)
    assert "real or hashed" not in text and text.endswith("GhostMap does not store the values" + ("." if "without" in key else
        "; it records only their shape (for example, an MD5-like hash), so it cannot confirm what they contain."))


def test_other_sensitive_findings_keep_their_description() -> None:
    found = judge(result(SENSITIVE, "issue", FIELDS, ["/rest/a"], [], [filled("data[].password"), _row("data[].password", "not_recorded")]))
    (exposed,) = [f for f in found.findings if f.check_id == SENSITIVE]
    assert exposed.description.key == "finding.sensitive_fields.description"
