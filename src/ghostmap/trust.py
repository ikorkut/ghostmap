"""Trust engine: turns check results into findings.

It answers three separate questions about each case (one check on one path):

1. How sure are we that the observation is right?  -> observation confidence
2. How much does it matter in this context?        -> impact
3. What do we report?                              -> status

Then it joins the cases with the same root cause to one finding.

The rules are İdil's and are written in ``docs/trust-rules.md``; the IDs (``T-CONF-1``) are the same here. This module
adds no rule of its own: a case without a rule is returned as "no impact rule" and never gets a default judgement.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Generic, Literal, TypeVar

from ghostmap.checks.disclosure import words_of
from ghostmap.checks.offline import INFERRED_INDEX_HEADERS
from ghostmap.models import (
    DEFAULT_RESPONSE_NOTE,
    CheckOutcome,
    CheckResult,
    Contribution,
    Finding,
    FindingStatus,
    Impact,
    ObservationConfidence,
    PathAssessment,
    SourceLocation,
)
from ghostmap.trust_texts import IMPACT_RULES, REMEDIATIONS

MEMORIES_PATH = "/rest/memories/"
CONFIGURATION_PATH = "/rest/admin/application-configuration"
DRIFT_REASON = "baseline drift: measurement conditions changed during the run"
UNCHECKED_REASON = "baseline could not be checked at the end of the run"
VALUE_NOTE = "value type (real or hashed) not verified"
DEFAULT_RESPONSE_CHECK = "probe.default_response"  # an approved path that only returned the default response

_CONFIDENCE_ORDER = ("inconclusive", "low", "medium", "high")
_IMPACT_ORDER = ("none", "low", "medium", "high")
# Checks that read the JSON fields: only these depend on whether all fields were recorded.
_FIELD_CHECKS = frozenset(
    {"disclosure.sensitive_fields", "disclosure.cache_control", "disclosure.challenge_answer", "disclosure.version_field"}
)
_SESSION_WORDS = frozenset({"sid", "session", "token", "auth", "jwt"})
_COOKIE = re.compile(r"cookie '(.*)' (.+)")
_FILLED = "filled: "

Baseline = Literal["stable", "drift", "not_completed", "not_run"]  # result of the closing canaries
# Every other result than "stable" limits the confidence of the whole run.
_BASELINE_LIMITS = {
    "drift": ("T-CONF-9", DRIFT_REASON),
    "not_completed": ("T-CONF-11", UNCHECKED_REASON),
    "not_run": ("T-CONF-11", UNCHECKED_REASON),
}

Answer = TypeVar("Answer")


class RuleMissingError(ValueError):
    """``docs/trust-rules.md`` has no rule for this case."""


@dataclass(frozen=True)
class PathFacts:
    """What is known about the requests for one path. Facts only."""

    status_codes: tuple[int, ...]  # one per answered request
    # Evidence IDs of the requests that should show the same result: every answered request for the path,
    # or both opening canaries of an area.
    repeats: frozenset[str]
    # Evidence IDs of other requests that returned the identical response ("/" and its canaries).
    identical: frozenset[str] = frozenset()
    content_varies: bool = False
    matches_default_response: bool | None = None
    fields_complete: bool = True
    sources: tuple[SourceLocation, ...] = ()


@dataclass(frozen=True)
class Case:
    """One check result for one path: the input of every rule."""

    check_id: str
    outcome: CheckOutcome
    summary: str
    context: tuple[str, ...]
    target_path: str | None  # None: the check saw no suitable response
    evidence_ids: tuple[str, ...]  # requests for this path that showed the result
    path: PathFacts | None  # None only without a path
    seen_in: frozenset[str] = frozenset()  # all requests that showed the result, also for other paths
    others: frozenset[tuple[str, CheckOutcome, str]] = frozenset()  # check, outcome, summary on the same path
    baseline: Baseline = "stable"


@dataclass(frozen=True)
class Decision(Generic[Answer]):
    """An answer with the rules behind it and the reason in words (T-EXP-1)."""

    answer: Answer
    rules: tuple[str, ...]
    reason: str


# --- 1. confidence --------------------------------------------------------------------------------------


def observation_confidence(case: Case) -> Decision[ObservationConfidence]:
    if case.outcome == "inconclusive" or case.path is None:
        return Decision("inconclusive", ("T-CONF-5",), "there is no data to decide")
    found = [*_weak_points(case.path, case)] or [_confirmed(case.path, case)]
    # T-CONF-10: the lowest one wins.
    lowest = min(found, key=lambda decision: _CONFIDENCE_ORDER.index(decision.answer))
    if len({decision.answer for decision in found}) > 1:
        lowest = replace(lowest, rules=(*lowest.rules, "T-CONF-10"))
    if case.outcome == "issue" and not case.path.fields_complete and case.check_id in _FIELD_CHECKS:
        reason = f"{lowest.reason}; not all fields were recorded, but a problem that was seen stays observed"
        if "T-CONF-8" not in lowest.rules:
            lowest = replace(lowest, rules=(*lowest.rules, "T-CONF-8"), reason=reason)
    if case.baseline != "stable":  # last: it sets the upper limit
        rule, why = _BASELINE_LIMITS[case.baseline]
        answer = "medium" if lowest.answer == "high" else lowest.answer
        return Decision(answer, (*lowest.rules, rule), f"{lowest.reason}; {why}")
    return lowest


def _weak_points(path: PathFacts, case: Case) -> Iterable[Decision[ObservationConfidence]]:
    if len(set(path.status_codes)) > 1:
        yield Decision("low", ("T-CONF-4",), "the status code differs between the requests")
    if not path.fields_complete and case.check_id in _FIELD_CHECKS and _depends_on_missing_fields(case):
        yield Decision("low", ("T-CONF-4", "T-CONF-8"), "not all fields were recorded, and the result depends on them")
    if any(text.endswith(INFERRED_INDEX_HEADERS) for text in case.context):
        yield Decision("medium", ("T-CONF-3",), "the observation rests on an inference")
    if len(path.repeats | path.identical) < 2:
        yield Decision("medium", ("T-CONF-3",), "there is only one answered request")
    elif not path.repeats <= case.seen_in:
        yield Decision("medium", ("T-CONF-3",), "the result of the check differs between the requests")


def _depends_on_missing_fields(case: Case) -> bool:
    """Missing fields can hide a problem. "All sensitive fields are empty" is also only true for the recorded ones."""
    if case.outcome == "pass":
        return True
    return case.check_id == "disclosure.sensitive_fields" and _filled_fields(case) is None


def _confirmed(path: PathFacts, case: Case) -> Decision[ObservationConfidence]:
    # Only a claim of existence needs a response different from the default one.
    if case.check_id == "disclosure.source_map" and case.outcome == "issue" and path.matches_default_response is not False:
        raise RuleMissingError("existence is claimed, but the response was not told apart from the default one")
    count = len(path.repeats | path.identical)
    reason = f"same status code and same result of the check in {count} of {count} requests"
    if path.identical:
        reason += " (the canaries returned the identical page)"
    if path.content_varies:
        reason += "; the body varies, the checked property does not"
    return Decision("high", ("T-CONF-1", "T-CONF-7") if path.identical or path.content_varies else ("T-CONF-1",), reason)


# --- 2. impact -------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Problem:
    """A kind of problem. Cases with the same problem form one finding, unless a T-GRP rule says otherwise."""

    title: str
    remediation: tuple[str, ...]
    grouping: str = "T-GRP-11"


_STACK_TRACE = Problem("Verbose error handling", ("T-REM-5",), "T-GRP-4")
_VERSION = Problem("Framework version in error pages", ("T-REM-6",), "T-GRP-5")
_ANY_ORIGIN = Problem("Any origin may read responses", ("T-REM-4",), "T-GRP-3")
_SENSITIVE = Problem("Sensitive fields without a session", ("T-REM-1",), "T-GRP-10")
_CACHE = Problem("Sensitive response without cache protection", ("T-REM-3",))

# Check, part of its summary, problem, rule on the main page, rule on error pages, rule elsewhere.
# A fact of a check without a line here has no rule.
_P = Problem
_PROBLEMS: tuple[tuple[str, str, Problem, tuple[str, str, str]], ...] = (
    ("csp.present", "", _P("No Content-Security-Policy", ("T-REM-9",), "T-GRP-7"), ("T-IMP-5", "T-IMP-6", "T-IMP-39")),
    ("csp.script_src", "", _P("Weak Content-Security-Policy for scripts", ("T-REM-12",)), ("", "", "")),  # _script_rules
    ("csp.object_src", "not restricted", _P("CSP without object-src", ("T-REM-12",)), ("T-IMP-19",) * 3),
    ("csp.object_src", "any host", _P("CSP with a broad object-src", ("T-REM-12",)), ("T-IMP-40",) * 3),
    ("csp.base_uri", "not restricted", _P("CSP without base-uri", ("T-REM-12",)), ("T-IMP-19",) * 3),
    ("csp.base_uri", "any base address", _P("CSP with a broad base-uri", ("T-REM-12",)), ("T-IMP-40",) * 3),
    ("headers.nosniff", "", _P("No nosniff", ("T-REM-11",)), ("T-IMP-13",) * 3),
    ("headers.frame_protection", "", _P("No frame protection", ("T-REM-11",)), ("T-IMP-14", "T-IMP-15", "T-IMP-15")),
    ("headers.permissions_policy", "", _P("No Permissions-Policy", ("T-REM-11",)), ("T-IMP-16",) * 3),
    ("headers.referrer_policy", "no valid", _P("No Referrer-Policy", ("T-REM-10",), "T-GRP-8"), ("T-IMP-9",) * 3),
    ("headers.referrer_policy", "full address", _P("Unsafe Referrer-Policy", ("T-REM-10",)), ("T-IMP-37",) * 3),
    ("cookies.httponly", "session", _P("Session cookie without HttpOnly", ("T-REM-13",)), ("T-IMP-20",) * 3),
    ("cookies.httponly", "other", _P("Cookie without HttpOnly", ("T-REM-13",)), ("T-IMP-30",) * 3),
    ("cookies.samesite none", "session", _P("Session cookie with SameSite=None", ("T-REM-13",)), ("T-IMP-31",) * 3),
    ("cookies.samesite none", "other", _P("Cookie with SameSite=None", ("T-REM-13",)), ("T-IMP-32",) * 3),
    ("cookies.samesite", "", _P("Cookie without SameSite", ("T-REM-13",)), ("T-IMP-21",) * 3),
    ("cookies.domain", "", _P("Cookie with a broad Domain", ("T-REM-13",)), ("T-IMP-22",) * 3),
    ("cookies.secure", "", _P("Cookie without Secure", ("T-REM-13",)), ("T-IMP-23",) * 3),
    ("cors.allow_origin", "any origin may read", _ANY_ORIGIN, ("T-IMP-10",) * 3),
    ("cors.allow_origin", "any origin is allowed, together", _P("CORS * with credentials", ("T-REM-4",)), ("T-IMP-27",) * 3),
    ("cors.allow_origin", "'null' is allowed, together", _P("CORS null with credentials", ("T-REM-4",)), ("T-IMP-26",) * 3),
    ("cors.allow_origin", "'null' is allowed;", _P("CORS allows the origin null", ("T-REM-4",)), ("T-IMP-33",) * 3),
    ("cors.allow_origin", "several", _P("Several CORS origin headers", ("T-REM-4",)), ("T-IMP-34",) * 3),
    ("disclosure.sensitive_fields", "", _SENSITIVE, ("", "", "")),  # _sensitive_fields
    ("disclosure.cache_control", "", _CACHE, ("T-IMP-11",) * 3),
    ("disclosure.challenge_answer", "", _P("Challenge answer sent with the challenge", ("T-REM-8",)), ("T-IMP-4",) * 3),
    ("disclosure.version_field", "", _P("Application version is public", ("T-REM-7",)), ("T-IMP-8",) * 3),
    ("disclosure.server_header", "with a version", _P("Server software and version", ("T-REM-14",)), ("T-IMP-24",) * 3),
    ("disclosure.server_header", "without a version", _P("Server software is named", ("T-REM-14",)), ("T-IMP-38",) * 3),
    ("disclosure.stack_trace", "", _STACK_TRACE, ("T-IMP-3",) * 3),
    ("disclosure.framework_version", "", _VERSION, ("T-IMP-7",) * 3),
    ("disclosure.source_map", "", _P("Readable source map", ("T-REM-14",)), ("T-IMP-25",) * 3),
)


def is_session_cookie(name: str) -> bool:
    """T-IMP-29. Only the name is left to recognise it, because the value is masked."""
    lower = name.lower()
    if "csrf" in lower or "xsrf" in lower:
        return False
    return "sess" in lower or bool(_SESSION_WORDS.intersection(words_of(name)))


def _problem(case: Case) -> tuple[Problem, tuple[str, str, str]]:
    check_id, text = case.check_id, case.summary
    if cookie := _COOKIE.fullmatch(text):  # the name comes from the server and must not be taken for our own text
        name, text = cookie.groups()
        if check_id == "cookies.httponly" or "(SameSite=None)" in text:
            check_id += " none" if check_id == "cookies.samesite" else ""
            text = "session" if is_session_cookie(name) else "other"
    for known_check, part, problem, rules in _PROBLEMS:
        if known_check == check_id and part in text:
            return problem, rules
    raise RuleMissingError("no impact rule")


def contextual_impact(case: Case) -> Decision[Impact]:
    if case.outcome != "issue":
        return _impact("T-IMP-28")
    problem, (on_main_page, on_error_page, elsewhere) = _problem(case)
    if problem is _SENSITIVE:
        return _sensitive_fields(case)
    if case.check_id == "csp.present" and "Report-Only" in case.summary:
        page = replace(case, summary="no Content-Security-Policy")
        found, (_, reason) = contextual_impact(page), IMPACT_RULES["T-IMP-41"]
        return replace(found, rules=(*found.rules, "T-IMP-41"), reason=f"{found.reason}. {reason.rstrip('.')}")
    is_main = case.target_path == "/"
    if case.check_id == "csp.script_src":
        return _script_rules(case.summary, is_main)
    if is_main:
        return _impact(on_main_page)
    codes = case.path.status_codes if case.path else ()
    return _impact(on_error_page if codes and min(codes) >= 400 else elsewhere)


def _impact(rule: str, *more: str, extra: str = "") -> Decision[Impact]:
    level, reason = IMPACT_RULES[rule]
    while same := re.fullmatch(r"As (T-IMP-\d+)\.", reason):  # show the reason itself, not only a reference
        reason = IMPACT_RULES[same[1]][1]
    return Decision(level, (rule, *more), reason.rstrip(".") + extra)  # type: ignore[arg-type]


def _script_rules(summary: str, is_main: bool) -> Decision[Impact]:
    rules = []
    if "'unsafe-" in summary or "any host" in summary:
        rules.append("T-IMP-17" if is_main else "T-IMP-18")
    if "any host" in summary or "not restricted" in summary:  # the check does not tell * from http:, https: or data:
        rules.append("T-IMP-35" if is_main else "T-IMP-36")
    if not rules:
        raise RuleMissingError("no impact rule")
    return _impact(*rules)


def _filled_fields(case: Case) -> str | None:
    return next((text.removeprefix(_FILLED) for text in case.context if text.startswith(_FILLED)), None)


def _sensitive_fields(case: Case) -> Decision[Impact]:
    filled = _filled_fields(case)
    if filled is None:
        if any(text.startswith("filled or empty is not known") for text in case.context):
            raise RuleMissingError("no impact rule")  # only in evidence that did not record emptiness
        return _impact("T-IMP-2")
    issues = {check_id: summary for check_id, outcome, summary in case.others if outcome == "issue"}
    extra = f" without a session; filled fields: {filled} ({VALUE_NOTE})"
    any_origin = "any origin may read" in issues.get("cors.allow_origin", "")
    if any_origin and "disclosure.cache_control" in issues:
        combination = IMPACT_RULES["T-IMP-12"][1].rstrip(".")
        return _impact("T-IMP-1", "T-IMP-12", extra=f"{extra}. Increased by CORS * and no no-store: {combination}")
    return _impact("T-IMP-1", extra=extra)


# --- 3. status -------------------------------------------------------------------------------------------


def final_status(case: Case, confidence: ObservationConfidence) -> Decision[FindingStatus]:
    if case.outcome == "issue":
        if confidence == "high":
            return Decision("finding", ("T-STAT-1",), "the evidence shows the problem directly, with high confidence")
        return Decision("potential", ("T-STAT-2",), f"the confidence is only {confidence}")
    if _is_disproved(case):
        return Decision("false_alarm", ("T-STAT-3",), "status 200 looked like a hit, but it is the server's default response")
    if case.outcome in ("pass", "inconclusive"):
        return Decision(case.outcome, ("T-STAT-4",), "taken from the check")
    raise RuleMissingError("not_applicable does not become a finding")  # T-STAT-5, see evaluate()


def _is_disproved(case: Case) -> bool:
    return (
        case.check_id in ("disclosure.source_map", DEFAULT_RESPONSE_CHECK)
        and case.outcome == "pass"
        and case.path is not None
        and set(case.path.status_codes) == {200}
        and case.path.matches_default_response is True
    )


def assess(case: Case) -> PathAssessment:
    """Apply the rules in a fixed order. The rationale contains the reason of every rule."""
    confidence = observation_confidence(case)
    impact = contextual_impact(case)
    status = final_status(case, confidence.answer)
    steps = {"Confidence": confidence, "Impact": impact, "Status": status}
    if ("disclosure.sensitive_fields", "pass") in {(c, o) for c, o, _ in case.others} and "T-IMP-10" in impact.rules:
        impact = replace(impact, reason=f"{impact.reason}; the response has no field with a sensitive name")
        steps["Impact"] = impact
    return PathAssessment(
        check_id=case.check_id,
        target_path=case.target_path,
        source=list(case.path.sources) if case.path else [],
        evidence_summary="; ".join([case.summary, *case.context]),
        evidence_id=sorted({*case.evidence_ids, *(case.path.identical if case.path else ())}),
        observation_confidence=confidence.answer,
        impact=impact.answer,
        status=status.answer,
        rule_ids=[rule for step in steps.values() for rule in step.rules],
        rationale=" ".join(f"{name} {step.answer}: {step.reason}." for name, step in steps.items()),
    )


# --- cases ------------------------------------------------------------------------------------------------


def build_cases(
    results: Iterable[CheckResult],
    facts: Mapping[str, PathFacts],
    evidence: Mapping[str, Collection[str]],
    baseline: Baseline = "stable",
) -> list[Case]:
    """Split grouped check results into one case per path.

    ``evidence`` has the evidence IDs of every path, including "/" and canaries. A path without
    evidence of its own is an error: a case must never show the evidence of another path, or none.
    Results that differ only in their context are the same result of the check.
    """
    results = list(results)
    seen: dict[tuple[str, CheckOutcome, str], set[str]] = {}
    on_path: dict[str, set[tuple[str, CheckOutcome, str]]] = {}
    for result in results:
        key = (result.check_id, result.outcome, result.summary)
        seen.setdefault(key, set()).update(result.evidence_ids)
        for target in result.affected:
            on_path.setdefault(target, set()).add(key)

    cases: dict[tuple[tuple[str, CheckOutcome, str], str | None], Case] = {}
    for result in results:
        key = (result.check_id, result.outcome, result.summary)
        targets: list[str | None] = [*result.affected] or [None]
        for target in targets:
            own = evidence.get(target, ()) if target is not None else ()
            evidence_ids = tuple(i for i in result.evidence_ids if i in own)
            if target is not None and (not evidence_ids or target not in facts):
                raise ValueError(f"{result.check_id}: no evidence for {target}")
            # A note about one response names its path; it says nothing about the other paths.
            context = [c for c in result.context if not c.endswith(INFERRED_INDEX_HEADERS) or c.startswith(f"{target}: ")]
            before = cases.get((key, target))
            cases[key, target] = Case(
                *key,
                context=tuple(dict.fromkeys([*(before.context if before else ()), *context])),
                target_path=target,
                evidence_ids=tuple(dict.fromkeys([*(before.evidence_ids if before else ()), *evidence_ids])),
                path=facts[target] if target is not None else None,
                seen_in=frozenset(seen[key]),
                others=frozenset(on_path.get(target or "", set()) - {key}),
                baseline=baseline,
            )
    return list(cases.values())


def default_response_cases(
    facts: Mapping[str, PathFacts], evidence: Mapping[str, Collection[str]], baseline: Baseline
) -> list[Case]:
    """Approved paths that returned 200 but only the default response (T-STAT-3). No check judges them."""
    return [
        Case(
            DEFAULT_RESPONSE_CHECK, "pass", DEFAULT_RESPONSE_NOTE, (), target, tuple(sorted(evidence[target])), path,
            seen_in=path.repeats, baseline=baseline,
        )
        for target, path in facts.items()
        if path.sources and path.matches_default_response is True and set(path.status_codes) == {200}
    ]  # fmt: skip


# --- 4. grouping ------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class NoRule:
    """A case for which the document has no rule. It is reported and never dropped."""

    check_id: str
    target_path: str | None
    summary: str
    reason: str


@dataclass(frozen=True)
class Assessment:
    findings: list[Finding]
    not_applicable: list[CheckResult]  # T-STAT-5: listed with their reason
    without_rule: list[NoRule]


@dataclass
class _Group:
    title: str
    rules: list[str] = field(default_factory=list)
    remediation: list[str] = field(default_factory=list)
    paths: list[PathAssessment] = field(default_factory=list)
    contributing: list[Contribution] = field(default_factory=list)


def evaluate(
    results: Iterable[CheckResult],
    facts: Mapping[str, PathFacts],
    evidence: Mapping[str, Collection[str]],
    now: datetime,
    baseline: Baseline = "stable",
    denied_with_500: Mapping[str, Collection[str]] | None = None,
) -> Assessment:
    """Judge every case and join the cases with the same root cause to one finding.

    ``denied_with_500`` has the paths whose 500 answer says "Blocked illegal activity", with evidence IDs.
    """
    results = list(results)
    cases = build_cases([r for r in results if r.outcome != "not_applicable"], facts, evidence, baseline)
    cases += default_response_cases(facts, evidence, baseline)
    groups: dict[object, _Group] = {}
    without_rule: list[NoRule] = []
    issues = {(c.check_id, c.target_path) for c in cases if c.outcome == "issue"}
    for case in cases:
        try:
            assessed = assess(case)
            _add(groups, case, assessed, issues)
        except RuleMissingError as error:
            without_rule.append(NoRule(case.check_id, case.target_path, case.summary, str(error)))
    _add_denied(groups, denied_with_500 or {}, without_rule)
    not_applicable = [result for result in results if result.outcome == "not_applicable"]
    return Assessment([_finding(group, now) for group in groups.values()], not_applicable, without_rule)


def _add(groups: dict[object, _Group], case: Case, assessed: PathAssessment, issues: set[tuple[str, str | None]]) -> None:
    if case.outcome != "issue":
        # Not a problem: keep the check's own grouping, but never mix different confidence.
        key = (case.check_id, case.summary, assessed.status, assessed.observation_confidence)
        groups.setdefault(key, _Group(case.summary)).paths.append(assessed)
        return

    problem, _ = _problem(case)
    has_sensitive_fields = ("disclosure.sensitive_fields", case.target_path) in issues
    if has_sensitive_fields and case.check_id in ("disclosure.cache_control", "cors.allow_origin"):
        group = _sensitive_group(groups, case.target_path)
        group.contributing.append(_contribution(case))
        if problem is _CACHE:
            group.remediation += problem.remediation
            group.rules += [rule for rule in assessed.rule_ids if rule == "T-IMP-11"]
            return  # the cache rule exists only because of the sensitive fields; CORS also has its own finding
    if problem is _SENSITIVE:
        group = _sensitive_group(groups, case.target_path)
    else:
        remediation = problem.remediation
        if problem is _VERSION and ("disclosure.stack_trace", case.target_path) in issues:
            problem = _STACK_TRACE  # the same error page
        group = groups.setdefault(problem, _Group(problem.title, [problem.grouping]))
        group.remediation += remediation
    group.paths.append(assessed)


def _sensitive_group(groups: dict[object, _Group], target: str | None) -> _Group:
    known = {
        MEMORIES_PATH: _Group("Unauthenticated exposure of user data", ["T-GRP-1"], ["T-REM-1"]),
        CONFIGURATION_PATH: _Group("Exposure of security question answers", ["T-GRP-2"], ["T-REM-2"]),
    }
    other = _Group(f"{_SENSITIVE.title}: {target}", [_SENSITIVE.grouping], [*_SENSITIVE.remediation])
    return groups.setdefault((_SENSITIVE, target), known.get(target or "", other))


def _contribution(case: Case) -> Contribution:
    return Contribution(target_path=str(case.target_path), summary=case.summary, evidence_id=list(case.evidence_ids))


def _add_denied(groups: dict[object, _Group], denied: Mapping[str, Collection[str]], without_rule: list[NoRule]) -> None:
    """T-GRP-6: access is denied with 500 instead of 403. This is not a server failure."""
    summary = "access is denied with status 500 ('Blocked illegal activity')"
    group = groups.get(_STACK_TRACE)
    for target, evidence_ids in denied.items():
        if group is None:
            without_rule.append(NoRule("T-GRP-6", target, summary, "there is no finding it could contribute to"))
            continue
        group.contributing.append(Contribution(target_path=target, summary=summary, evidence_id=sorted(evidence_ids)))
        group.rules.append("T-GRP-6")


def _finding(group: _Group, now: datetime) -> Finding:
    """T-GRP-9: the path with the highest impact decides; T-GRP-12: of these, the one with the highest confidence."""

    def weight(path: PathAssessment) -> tuple[int, int]:
        return _IMPACT_ORDER.index(path.impact), _CONFIDENCE_ORDER.index(path.observation_confidence)

    deciding = max(group.paths, key=weight)
    rules = [*deciding.rule_ids, *group.rules]
    if len({path.impact for path in group.paths}) > 1:
        rules.append("T-GRP-9")
    if len({p.observation_confidence for p in group.paths if p.impact == deciding.impact}) > 1:
        rules.append("T-GRP-12")
    values = deciding.model_dump() | {
        "evidence_id": sorted({i for path in group.paths for i in path.evidence_id}),
        "rule_ids": list(dict.fromkeys(rules)),
    }
    return Finding(
        **values,
        title=group.title,
        timestamp=now,
        paths=group.paths,
        contributing=group.contributing,
        remediation="\n\n".join(REMEDIATIONS[rule] for rule in dict.fromkeys(group.remediation)),
    )
