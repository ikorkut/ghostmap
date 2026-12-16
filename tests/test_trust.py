"""Tests for the structure of the trust engine, and the harness for İdil's rules.

The structure is tested with replacement rules. They are only test data and not a proposal.
"""

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from ghostmap import trust
from ghostmap.models import Candidate, CheckResult, Observation, ProbeAttempt, SourceLocation, SourceRef
from ghostmap.trust import Case, PathFacts, RuleMissingError, Rules, assess, build_cases, path_facts

NOW = datetime(2026, 1, 1, tzinfo=UTC)
SOURCE = SourceLocation(file_url="http://127.0.0.1:3000/main.js", offset=7)


def facts(**changes) -> PathFacts:
    values = {
        "category": "server_api", "extraction_confidence": "high", "status_codes": (200, 200), "stability": "stable",
        "matches_default_response": False, "notes": (), "sources": (SOURCE,),
    }  # fmt: skip
    return PathFacts(**(values | changes))


def case(**changes) -> Case:
    values = {
        "check_id": "test.check", "outcome": "issue", "summary": "seen", "context": ("more",), "target_path": "/rest/a",
        "evidence_ids": ("E-0002",), "path": facts(), "other_issues": frozenset(),
    }  # fmt: skip
    return Case(**(values | changes))


def result(check_id: str, outcome: str, affected: list[str], evidence_ids: list[str]) -> CheckResult:
    return CheckResult(check_id=check_id, outcome=outcome, summary="s", affected=affected, evidence_ids=evidence_ids)


# --- İdil's rules


# TODO(idil): rule. One line per decision: (case(...), confidence, impact, status)
EXPECTED: list[tuple[Case, str, str, str]] = []


@pytest.mark.parametrize(("given", "confidence", "impact", "status"), EXPECTED)
def test_rules(given: Case, confidence: str, impact: str, status: str) -> None:
    found = assess(given, NOW)
    assert (found.observation_confidence, found.impact, found.status) == (confidence, impact, status)


def test_missing_rules_raise_and_never_give_a_default() -> None:
    """Remove each line when its rule is written."""
    with pytest.raises(RuleMissingError, match="observation_confidence"):
        trust.observation_confidence(case())
    with pytest.raises(RuleMissingError, match="contextual_impact"):
        trust.contextual_impact(case())
    with pytest.raises(RuleMissingError, match="final_status"):
        trust.final_status(case(), "high", "high")
    with pytest.raises(RuleMissingError, match="remediation"):
        trust.remediation(case(), "finding")


# --- structure


def replacement_rules(calls: list) -> Rules:
    def status(given, confidence, impact):
        calls.append((confidence, impact))
        return "potential", "reason three"

    def fix(given, status):
        calls.append(status)
        return "do this"

    return Rules(lambda given: ("low", "reason one"), lambda given: ("medium", "reason two"), status, fix)


def test_assess_passes_answers_on_and_keeps_every_reason() -> None:
    calls: list = []
    found = assess(case(), NOW, replacement_rules(calls))
    assert calls == [("low", "medium"), "potential"]
    assert (found.observation_confidence, found.impact, found.status) == ("low", "medium", "potential")
    assert found.rationale == "Confidence: reason one. Impact: reason two. Status: reason three."
    assert (found.evidence_summary, found.evidence_id, found.remediation) == ("seen; more", ["E-0002"], "do this")
    assert (found.target_path, found.source, found.timestamp) == ("/rest/a", [SOURCE], NOW)


def test_path_without_facts_has_no_source() -> None:
    assert assess(case(target_path="/", path=None), NOW, replacement_rules([])).source == []


def test_finding_refuses_unknown_answers_and_naive_times() -> None:
    wrong = Rules(lambda given: ("certain", "x"), lambda given: ("low", "x"), lambda *a: ("pass", "x"), lambda *a: "")
    with pytest.raises(ValidationError):
        assess(case(), NOW, wrong)
    with pytest.raises(ValidationError):
        assess(case(), datetime(2026, 1, 1), replacement_rules([]))


def test_each_path_becomes_a_case_with_its_own_evidence() -> None:
    known = facts()
    cases = build_cases(
        [result("a", "issue", ["/", "/rest/a"], ["E-0002", "E-0005", "E-0006"])],
        {"/rest/a": known},
        {"/": {"E-0002"}, "/rest/a": {"E-0005", "E-0006", "E-0009"}},
    )
    assert [(c.target_path, c.evidence_ids, c.path) for c in cases] == [
        ("/", ("E-0002",), None),
        ("/rest/a", ("E-0005", "E-0006"), known),
    ]


@pytest.mark.parametrize("evidence", [{}, {"/rest/a": set()}, {"/rest/a": {"E-0009"}}])
def test_path_without_its_own_evidence_is_an_error(evidence: dict) -> None:
    with pytest.raises(ValueError, match="no evidence for /rest/a"):
        build_cases([result("a", "issue", ["/rest/a"], ["E-0002"])], {}, evidence)


def test_result_without_paths_is_kept() -> None:
    (only,) = build_cases([result("cookies.secure", "inconclusive", [], [])], {}, {})
    assert (only.outcome, only.target_path, only.evidence_ids) == ("inconclusive", None, ())


def test_other_issues_name_only_issues_on_the_same_path() -> None:
    results = [
        result("a", "issue", ["/x", "/y"], ["E-0001", "E-0002"]),
        result("b", "issue", ["/x"], ["E-0001"]),
        result("c", "pass", ["/x"], ["E-0001"]),
    ]
    cases = build_cases(results, {}, {"/x": {"E-0001"}, "/y": {"E-0002"}})
    assert [(c.check_id, c.target_path, c.other_issues) for c in cases] == [
        ("a", "/x", {"b"}),
        ("a", "/y", frozenset()),
        ("b", "/x", {"a"}),
        ("c", "/x", {"a", "b"}),
    ]


def test_path_facts_are_taken_from_observation_and_candidate() -> None:
    source = SourceRef(file_url=SOURCE.file_url, offset=7, line=1, column=8, pattern="p", snippet="s")
    candidate = Candidate(
        path="/rest/a", category="server_api", parametric=False, extraction_confidence="medium", sources=[source]
    )
    attempts = [
        ProbeAttempt(timestamp=NOW, method="GET", request_target="/rest/a", outcome=outcome, status_code=code)
        for outcome, code in (("response", 200), ("timeout", None))
    ]
    observation = Observation(
        request_target="/rest/a", category="server_api", extraction_confidence="medium", status="probed",
        attempts=attempts, stability="stable", matches_default_response=False, notes=["n"],
    )  # fmt: skip
    assert path_facts(observation, candidate) == facts(extraction_confidence="medium", status_codes=(200,), notes=("n",))
