"""Trust engine: turns check results into findings.

It answers three separate questions about each case (one check on one path):

1. How sure are we that the observation is right?  -> observation confidence
2. How much does it matter in this context?        -> impact
3. What do we report?                              -> status

Then it joins the cases with the same root cause to one finding.

The rules are İdil's and are written in ``docs/trust-rules.md``; the IDs (``T-CONF-1``) are the same here. This module
adds no rule of its own: a case without a rule is returned as "no impact rule" and never gets a default judgement.

Rules are chosen by message keys, never by the wording of a text, and reasons are message keys too (D24).
"""

from __future__ import annotations

import json
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Generic, Literal, TypeVar
from urllib.parse import urlsplit

from ghostmap.checks.csp import BROAD
from ghostmap.checks.disclosure import last_part, words_of
from ghostmap.checks.offline import INFERRED_INDEX_HEADERS
from ghostmap.models import (
    CheckOutcome,
    CheckResult,
    Contribution,
    Finding,
    FindingStatus,
    Impact,
    Message,
    ObservationConfidence,
    PathAssessment,
    Rationale,
    RelatedFinding,
    SourceLocation,
)
from ghostmap.trust_texts import IMPACT_LEVELS, SAME_REASON

MEMORIES_PATH = "/rest/memories/"
CONFIGURATION_PATH = "/rest/admin/application-configuration"
DEFAULT_RESPONSE_CHECK = "probe.default_response"  # an approved path that only returned the default response
# Derived from disclosure.sensitive_fields when a password field has MD5- or SHA-1-like values (D32, T-GRP-13).
WEAK_HASHING_CHECK = "disclosure.weak_password_hashing"
LISTING_CHECK = "disclosure.directory_listing"
REDIRECT_CHECK = "redirect.allowlist"

_CONFIDENCE_ORDER = ("inconclusive", "low", "medium", "high")
_IMPACT_ORDER = ("none", "low", "medium", "high")
# Checks that read the JSON fields: only these depend on whether all fields were recorded.
_FIELD_CHECKS = frozenset(
    {"disclosure.sensitive_fields", "disclosure.cache_control", "disclosure.challenge_answer", "disclosure.version_field"}
)
_SESSION_WORDS = frozenset({"sid", "session", "token", "auth", "jwt"})
_FILLED = "note.fields_filled"
_INFERRED = INFERRED_INDEX_HEADERS.key

Baseline = Literal["stable", "drift", "not_completed", "not_run"]  # result of the closing canaries
# Every other result than "stable" limits the confidence of the whole run.
_BASELINE_LIMITS = {
    "drift": ("T-CONF-9", "confidence.baseline_drift"),
    "not_completed": ("T-CONF-11", "confidence.baseline_unchecked"),
    "not_run": ("T-CONF-11", "confidence.baseline_unchecked"),
}

Answer = TypeVar("Answer")


class RuleMissingError(ValueError):
    """``docs/trust-rules.md`` has no rule for this case. ``reason`` is a message key."""

    def __init__(self, reason: str = "norule.no_impact_rule") -> None:
        super().__init__(reason)
        self.reason = reason


# What a check saw, as far as two requests can agree on it: check, outcome, message with its parameters.
Seen = tuple[str, CheckOutcome, str]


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
    message: Message
    notes: tuple[Message, ...]
    target_path: str | None  # None: the check saw no suitable response
    evidence_ids: tuple[str, ...]  # requests for this path that showed the result
    path: PathFacts | None  # None only without a path
    seen_in: frozenset[str] = frozenset()  # all requests that showed the result, also for other paths
    others: frozenset[tuple[str, CheckOutcome, str]] = frozenset()  # check, outcome, message key on the same path
    baseline: Baseline = "stable"


@dataclass(frozen=True)
class Decision(Generic[Answer]):
    """An answer with the rules behind it and the reasons as messages (T-EXP-1)."""

    answer: Answer
    rules: tuple[str, ...]
    reasons: tuple[Message, ...]


def _say(key: str, **params: int | str | list[str]) -> Message:
    return Message(key=key, params=params)


def _decide(answer: Answer, rules: tuple[str, ...], *keys: str) -> Decision[Answer]:
    return Decision(answer, rules, tuple(_say(key) for key in keys))


# --- 1. confidence --------------------------------------------------------------------------------------


def observation_confidence(case: Case) -> Decision[ObservationConfidence]:
    if case.outcome == "inconclusive" or case.path is None:
        return _decide("inconclusive", ("T-CONF-5",), "confidence.no_data")
    found = [*_weak_points(case.path, case)] or [_confirmed(case.path, case)]
    # T-CONF-10: the lowest one wins.
    lowest = min(found, key=lambda decision: _CONFIDENCE_ORDER.index(decision.answer))
    if len({decision.answer for decision in found}) > 1:
        lowest = replace(lowest, rules=(*lowest.rules, "T-CONF-10"))
    if case.outcome == "issue" and not case.path.fields_complete and case.check_id in _FIELD_CHECKS:
        if "T-CONF-8" not in lowest.rules:
            reasons = (*lowest.reasons, _say("confidence.seen_stays_observed"))
            lowest = replace(lowest, rules=(*lowest.rules, "T-CONF-8"), reasons=reasons)
    if case.baseline != "stable":  # last: it sets the upper limit
        rule, why = _BASELINE_LIMITS[case.baseline]
        answer = "medium" if lowest.answer == "high" else lowest.answer
        return Decision(answer, (*lowest.rules, rule), (*lowest.reasons, _say(why)))
    return lowest


def _weak_points(path: PathFacts, case: Case) -> Iterable[Decision[ObservationConfidence]]:
    if len(set(path.status_codes)) > 1:
        yield _decide("low", ("T-CONF-4",), "confidence.status_differs")
    if not path.fields_complete and case.check_id in _FIELD_CHECKS and _depends_on_missing_fields(case):
        yield _decide("low", ("T-CONF-4", "T-CONF-8"), "confidence.depends_on_missing_fields")
    if any(note.key == _INFERRED for note in case.notes):
        yield _decide("medium", ("T-CONF-3",), "confidence.inference")
    if case.check_id == WEAK_HASHING_CHECK:
        yield _decide("medium", ("T-CONF-12",), "confidence.shape_only")
    if len(path.repeats | path.identical) < 2:
        yield _decide("medium", ("T-CONF-3",), "confidence.one_request")
    elif not path.repeats <= case.seen_in:
        yield _decide("medium", ("T-CONF-3",), "confidence.result_differs")


def _depends_on_missing_fields(case: Case) -> bool:
    """Missing fields can hide a problem. "All sensitive fields are empty" is also only true for the recorded ones."""
    if case.outcome == "pass":
        return True
    return case.check_id == "disclosure.sensitive_fields" and _filled_fields(case) is None


def _confirmed(path: PathFacts, case: Case) -> Decision[ObservationConfidence]:
    # Only a claim of existence needs a response different from the default one.
    if case.check_id == "disclosure.source_map" and case.outcome == "issue" and path.matches_default_response is not False:
        raise RuleMissingError("norule.existence_unclear")
    reasons = [_say("confidence.same_result", count=len(path.repeats | path.identical))]
    if path.identical:
        reasons.append(_say("confidence.identical_canaries"))
    if path.content_varies:
        reasons.append(_say("confidence.body_varies"))
    rules = ("T-CONF-1", "T-CONF-7") if path.identical or path.content_varies else ("T-CONF-1",)
    return Decision("high", rules, tuple(reasons))


# --- 2. impact -------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Problem:
    """A kind of problem. Cases with the same problem form one finding, unless a T-GRP rule says otherwise."""

    name: str  # finding.<name>.title and finding.<name>.description have the texts
    remediation: tuple[str, ...]
    grouping: str = "T-GRP-11"


_STACK_TRACE = Problem("verbose_errors", ("T-REM-5",), "T-GRP-4")
_VERSION = Problem("framework_version", ("T-REM-6",), "T-GRP-5")
_SENSITIVE = Problem("sensitive_fields", ("T-REM-1",), "T-GRP-10")
_EMPTY_SENSITIVE = Problem("empty_sensitive_fields", ("T-REM-1",))
_SENSITIVE_BY_PATH = {
    MEMORIES_PATH: Problem("user_data", ("T-REM-1",), "T-GRP-1"),
    CONFIGURATION_PATH: Problem("security_answers", ("T-REM-2",), "T-GRP-2"),
}
_CACHE = Problem("unprotected_cache", ("T-REM-3",))
_NO_CSP = Problem("no_csp", ("T-REM-9",), "T-GRP-7")
_NO_NOSNIFF = Problem("no_nosniff", ("T-REM-11",))
_NO_FRAME_PROTECTION = Problem("no_frame_protection", ("T-REM-11",))
_WEAK_SCRIPTS = Problem("weak_csp_scripts", ("T-REM-12",))
_LISTING = Problem("directory_listing", ("T-REM-15",), "T-GRP-14")
_WEAK_HASHING = Problem("weak_password_hashing", ("T-REM-16",), "T-GRP-13")
_REDIRECT = Problem("redirect_allowlist", ("T-REM-17",), "T-GRP-15")

# Rules for the main page, for error pages and for all other pages.
PageRules = tuple[str, str, str]
_CSP_RULES: PageRules = ("T-IMP-5", "T-IMP-6", "T-IMP-39")
_FRAME_RULES: PageRules = ("T-IMP-14", "T-IMP-15", "T-IMP-15")

# Message key of the check -> problem and impact rule. A key without a line here has no rule.
_P = Problem
_PROBLEMS: dict[str, tuple[Problem, str | PageRules]] = {
    "check.csp.missing": (_NO_CSP, _CSP_RULES),
    "check.csp.report_only": (_NO_CSP, _CSP_RULES),
    "check.csp.script_unrestricted": (_WEAK_SCRIPTS, ("T-IMP-35", "T-IMP-36", "T-IMP-36")),
    "check.csp.script_weak": (_WEAK_SCRIPTS, ("T-IMP-17", "T-IMP-18", "T-IMP-18")),
    "check.csp.object_unrestricted": (_P("no_object_src", ("T-REM-12",)), "T-IMP-19"),
    "check.csp.object_weak": (_P("broad_object_src", ("T-REM-12",)), "T-IMP-40"),
    "check.csp.base_unrestricted": (_P("no_base_uri", ("T-REM-12",)), "T-IMP-19"),
    "check.csp.base_weak": (_P("broad_base_uri", ("T-REM-12",)), "T-IMP-40"),
    "check.headers.nosniff_missing": (_NO_NOSNIFF, "T-IMP-13"),
    "check.headers.nosniff_invalid": (_NO_NOSNIFF, "T-IMP-13"),
    "check.headers.frame_missing": (_NO_FRAME_PROTECTION, _FRAME_RULES),
    "check.headers.frame_ancestors_broad": (_NO_FRAME_PROTECTION, _FRAME_RULES),
    "check.headers.x_frame_options_invalid": (_NO_FRAME_PROTECTION, _FRAME_RULES),
    "check.headers.permissions_missing": (_P("no_permissions_policy", ("T-REM-11",)), "T-IMP-16"),
    "check.headers.referrer_missing": (_P("no_referrer_policy", ("T-REM-10",), "T-GRP-8"), "T-IMP-9"),
    "check.headers.referrer_unsafe": (_P("unsafe_referrer_policy", ("T-REM-10",)), "T-IMP-37"),
    "check.cookies.samesite_missing": (_P("cookie_samesite", ("T-REM-13",)), "T-IMP-21"),
    "check.cookies.domain_set": (_P("cookie_domain", ("T-REM-13",)), "T-IMP-22"),
    "check.cookies.secure_missing": (_P("cookie_secure", ("T-REM-13",)), "T-IMP-23"),
    "check.cors.any_origin": (_P("any_origin", ("T-REM-4",), "T-GRP-3"), "T-IMP-10"),
    "check.cors.any_origin_credentials": (_P("wildcard_credentials", ("T-REM-4",)), "T-IMP-27"),
    "check.cors.null_credentials": (_P("null_credentials", ("T-REM-4",)), "T-IMP-26"),
    "check.cors.null": (_P("null_origin", ("T-REM-4",)), "T-IMP-33"),
    "check.cors.several_origins": (_P("several_origins", ("T-REM-4",)), "T-IMP-34"),
    "check.disclosure.sensitive_fields": (_SENSITIVE, "T-IMP-1"),  # or T-IMP-2, see _sensitive_fields
    "check.disclosure.cache_unprotected": (_CACHE, "T-IMP-11"),
    "check.disclosure.challenge_answer": (_P("challenge_answer", ("T-REM-8",)), "T-IMP-4"),
    "check.disclosure.version_field": (_P("app_version", ("T-REM-7",)), "T-IMP-8"),
    "check.disclosure.server_version": (_P("server_version", ("T-REM-14",)), "T-IMP-24"),
    "check.disclosure.server_name": (_P("server_name", ("T-REM-14",)), "T-IMP-38"),
    "check.disclosure.stack_trace": (_STACK_TRACE, "T-IMP-3"),
    "check.disclosure.framework_version": (_VERSION, "T-IMP-7"),
    "check.disclosure.source_map_readable": (_P("source_map", ("T-REM-14",)), "T-IMP-25"),
    "check.disclosure.directory_listing": (_LISTING, "T-IMP-42"),  # or T-IMP-43, see _directory_listing
    "check.disclosure.weak_password_hashing": (_WEAK_HASHING, "T-IMP-44"),
    "check.redirect.external_accepted": (_REDIRECT, "T-IMP-45"),
}
# The same for cookies, where the name decides: session cookie, other cookie (T-IMP-29).
_NO_HTTPONLY = (
    (_P("session_cookie_httponly", ("T-REM-13",)), "T-IMP-20"),
    (_P("cookie_httponly", ("T-REM-13",)), "T-IMP-30"),
)
_SAMESITE_NONE = (
    (_P("session_cookie_samesite_none", ("T-REM-13",)), "T-IMP-31"),
    (_P("cookie_samesite_none", ("T-REM-13",)), "T-IMP-32"),
)
_COOKIE_PROBLEMS = {
    "check.cookies.httponly_missing": _NO_HTTPONLY,
    "check.cookies.samesite_none": _SAMESITE_NONE,
    "check.cookies.samesite_none_insecure": _SAMESITE_NONE,
}


def is_session_cookie(name: str) -> bool:
    """T-IMP-29. Only the name is left to recognise it, because the value is masked."""
    lower = name.lower()
    if "csrf" in lower or "xsrf" in lower:
        return False
    return "sess" in lower or bool(_SESSION_WORDS.intersection(words_of(name)))


def _problem(case: Case) -> tuple[Problem, str | PageRules]:
    key = case.message.key
    if key in _COOKIE_PROBLEMS:
        for_session, for_other = _COOKIE_PROBLEMS[key]
        return for_session if is_session_cookie(str(case.message.params["name"])) else for_other
    if key not in _PROBLEMS:
        raise RuleMissingError
    return _PROBLEMS[key]


def contextual_impact(case: Case) -> Decision[Impact]:
    if case.outcome != "issue":
        return _impact("T-IMP-28")
    problem, rules = _problem(case)
    if problem is _SENSITIVE:
        return _sensitive_fields(case)
    if problem is _LISTING:
        return _directory_listing(case)
    rule = rules if isinstance(rules, str) else _rule_for_page(case, rules)
    if case.message.key == "check.csp.script_weak":
        return _weak_scripts(case, rule)
    if case.message.key == "check.csp.report_only":
        return _impact(rule, "T-IMP-41", also=[_reason("T-IMP-41")])
    if rule == "T-IMP-10" and ("disclosure.sensitive_fields", "pass") in {(check, outcome) for check, outcome, _ in case.others}:
        return _impact(rule, also=[_say("rationale.no_sensitive_fields")])
    return _impact(rule)


def _rule_for_page(case: Case, rules: PageRules) -> str:
    on_main_page, on_error_page, elsewhere = rules
    if case.target_path == "/":
        return on_main_page
    codes = case.path.status_codes if case.path else ()
    return on_error_page if codes and min(codes) >= 400 else elsewhere


def _reason(rule: str) -> Message:
    while rule in SAME_REASON:
        rule = SAME_REASON[rule]
    return _say(f"impact.{rule}")


def _impact(rule: str, *more: str, also: Collection[Message] = ()) -> Decision[Impact]:
    return Decision(IMPACT_LEVELS[rule], (rule, *more), (_reason(rule), *also))  # type: ignore[arg-type]


def _weak_scripts(case: Case, rule: str) -> Decision[Impact]:
    """The check does not tell ``*`` from http:, https: and data:, so a broad source falls under both rules."""
    sources = case.message.params["sources"]
    for_broad = {"T-IMP-17": "T-IMP-35", "T-IMP-18": "T-IMP-36"}[rule]
    return _impact(rule, for_broad) if BROAD in sources else _impact(rule)  # type: ignore[operator]


def _filled_fields(case: Case) -> list[str] | None:
    return next((list(note.params["fields"]) for note in case.notes if note.key == _FILLED), None)  # type: ignore[arg-type]


# Shape labels that point to a fast, unsalted hash when they appear in a password field (D32).
WEAK_HASH_SHAPES = frozenset({"hex_hash_md5_like", "hex_hash_sha1_like"})
# A password field: one of these words in the last part of its name, in any case (İdil, 2026-12-17).
PASSWORD_WORDS = frozenset({"password", "passwd", "pwd"})


def weak_password_hashing(case: Case) -> list[str]:
    """Password fields whose values look like an MD5 or SHA-1 hash: the observation "weak password hashing" (D32).

    It becomes a finding of its own (T-GRP-13), see :func:`weak_hashing_cases`.
    """
    return [str(note.params["field"]) for note in _weak_password_rows(case)]


def _weak_password_rows(case: Case) -> list[Message]:
    found = []
    for note in case.notes:
        if note.key != "note.field_row.filled":
            continue
        if PASSWORD_WORDS.intersection(words_of(last_part(str(note.params["field"])))):
            if WEAK_HASH_SHAPES.intersection(note.params["shapes"]):  # type: ignore[arg-type]
                found.append(note)
    return found


# One sentence per weak shape; only for password fields (İdil, 2026-12-17).
_LOOKS_HASHED = {
    "hex_hash_md5_like": "rationale.password_looks_hashed.md5",
    "hex_hash_sha1_like": "rationale.password_looks_hashed.sha1",
}


def _looks_hashed(case: Case) -> list[Message]:
    shapes = {shape for row in _weak_password_rows(case) for shape in row.params["shapes"]}  # type: ignore[union-attr]
    return [_say(key) for shape, key in _LOOKS_HASHED.items() if shape in shapes]


def _sensitive_fields(case: Case) -> Decision[Impact]:
    filled = _filled_fields(case)
    if filled is None:
        if any(note.key == "note.fields_unknown" for note in case.notes):
            raise RuleMissingError  # only in evidence that did not record emptiness
        return _impact("T-IMP-2")
    exposed = [_say("rationale.sensitive_exposed", fields=filled), *_looks_hashed(case)]
    issues = {key for _, outcome, key in case.others if outcome == "issue"}
    if {"check.cors.any_origin", "check.disclosure.cache_unprotected"} <= issues:
        combination = [*exposed, _say("rationale.combination"), _reason("T-IMP-12")]
        return _impact("T-IMP-1", "T-IMP-12", also=combination)
    return _impact("T-IMP-1", also=exposed)


def _directory_listing(case: Case) -> Decision[Impact]:
    """T-IMP-43 when at least one listed name looks sensitive; the count covers names beyond the shown ones."""
    count = next((note for note in case.notes if note.key == "note.listing_count"), None)
    if count is not None and int(count.params["sensitive"]) > 0:  # type: ignore[arg-type]
        return _impact("T-IMP-43")
    return _impact("T-IMP-42")


# --- 3. status -------------------------------------------------------------------------------------------


def final_status(case: Case, confidence: ObservationConfidence) -> Decision[FindingStatus]:
    if case.outcome == "issue":
        if case.check_id == WEAK_HASHING_CHECK:  # that the value is a password hash is an assumption
            return _decide("potential", ("T-STAT-2",), "status.assumed_password_hash")
        if case.check_id == REDIRECT_CHECK:  # whether a destination is still needed is a human judgement
            return _decide("potential", ("T-STAT-2",), "status.destination_needs_review")
        listing = ("status.contents_not_requested",) if case.check_id == LISTING_CHECK else ()
        if confidence == "high":
            return _decide("finding", ("T-STAT-1",), "status.shown_directly", *listing)
        return _decide("potential", ("T-STAT-2",), f"status.only_{confidence}", *listing)
    if _is_disproved(case):
        return _decide("false_alarm", ("T-STAT-3",), "status.disproved")
    if case.outcome in ("pass", "inconclusive"):
        return _decide(case.outcome, ("T-STAT-4",), "status.from_check")
    raise ValueError("not_applicable does not become a finding")  # T-STAT-5, see evaluate()


def _is_disproved(case: Case) -> bool:
    return (
        case.check_id in ("disclosure.source_map", DEFAULT_RESPONSE_CHECK)
        and case.outcome == "pass"
        and case.path is not None
        and set(case.path.status_codes) == {200}
        and case.path.matches_default_response is True
    )


def assess(case: Case) -> PathAssessment:
    """Apply the rules in a fixed order. The rationale contains the reasons of every step."""
    confidence = observation_confidence(case)
    impact = contextual_impact(case)
    status = final_status(case, confidence.answer)
    return PathAssessment(
        check_id=case.check_id,
        target_path=case.target_path,
        source=list(case.path.sources) if case.path else [],
        evidence_summary=[case.message, *case.notes],
        evidence_id=sorted({*case.evidence_ids, *(case.path.identical if case.path else ())}),
        observation_confidence=confidence.answer,
        impact=impact.answer,
        status=status.answer,
        rule_ids=[*confidence.rules, *impact.rules, *status.rules],
        rationale=Rationale(
            confidence=list(confidence.reasons), impact=list(impact.reasons), status=list(status.reasons)
        ),
    )


# --- cases ------------------------------------------------------------------------------------------------


def _seen(result: CheckResult) -> Seen:
    message = _message(result)
    return result.check_id, result.outcome, f"{message.key} {json.dumps(message.params, sort_keys=True)}"


def _message(result: CheckResult) -> Message:
    if result.message is None:
        raise ValueError(f"{result.check_id}: the check result has no message key")
    return result.message


def build_cases(
    results: Iterable[CheckResult],
    facts: Mapping[str, PathFacts],
    evidence: Mapping[str, Collection[str]],
    baseline: Baseline = "stable",
) -> list[Case]:
    """Split grouped check results into one case per path.

    ``evidence`` has the evidence IDs of every path, including "/" and canaries. A path without
    evidence of its own is an error: a case must never show the evidence of another path, or none.
    Results that differ only in their notes are the same result of the check.
    """
    results = list(results)
    seen: dict[Seen, set[str]] = {}
    on_path: dict[str, dict[Seen, str]] = {}
    for result in results:
        key = _seen(result)
        seen.setdefault(key, set()).update(result.evidence_ids)
        for target in result.affected:
            on_path.setdefault(target, {})[key] = _message(result).key

    cases: dict[tuple[Seen, str | None], Case] = {}
    for result in results:
        key = _seen(result)
        targets: list[str | None] = [*result.affected] or [None]
        for target in targets:
            own = evidence.get(target, ()) if target is not None else ()
            evidence_ids = tuple(i for i in result.evidence_ids if i in own)
            if target is not None and (not evidence_ids or target not in facts):
                raise ValueError(f"{result.check_id}: no evidence for {target}")
            # A note about one response names its path; it says nothing about the other paths.
            notes = [note for note in result.notes if note.params.get("path", target) == target]
            before = cases.get((key, target))
            cases[key, target] = Case(
                check_id=result.check_id,
                outcome=result.outcome,
                message=_message(result),
                notes=_without_repetition([*(before.notes if before else ()), *notes]),
                target_path=target,
                evidence_ids=tuple(dict.fromkeys([*(before.evidence_ids if before else ()), *evidence_ids])),
                path=facts[target] if target is not None else None,
                seen_in=frozenset(seen[key]),
                others=frozenset((k[0], k[1], name) for k, name in on_path.get(target or "", {}).items() if k != key),
                baseline=baseline,
            )
    return list(cases.values())


def _without_repetition(notes: Iterable[Message]) -> tuple[Message, ...]:
    found: list[Message] = []
    for note in notes:
        if note not in found:
            found.append(note)
    return tuple(found)


def weak_hashing_cases(cases: Iterable[Case]) -> list[Case]:
    """T-GRP-13: weak password hashing is its own finding. It comes from the same check result as the sensitive fields."""
    found = []
    for case in cases:
        if case.check_id != "disclosure.sensitive_fields" or case.outcome != "issue":
            continue
        fields = weak_password_hashing(case)
        if fields:
            rows = tuple(n for n in case.notes if n.key == "note.field_row.filled" and n.params["field"] in fields)
            message = _say("check.disclosure.weak_password_hashing", fields=fields)
            found.append(replace(case, check_id=WEAK_HASHING_CHECK, message=message, notes=rows))
    return found


def default_response_cases(
    facts: Mapping[str, PathFacts], evidence: Mapping[str, Collection[str]], baseline: Baseline
) -> list[Case]:
    """Approved paths that returned 200 but only the default response (T-STAT-3). No check judges them."""
    return [
        Case(
            DEFAULT_RESPONSE_CHECK, "pass", _say("check.probe.default_response"), (), target, tuple(sorted(evidence[target])), path,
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
    message: Message
    reason: Message
    notes: tuple[Message, ...] = ()  # what the check saw, for example the names in a directory listing


@dataclass(frozen=True)
class Assessment:
    findings: list[Finding]
    not_applicable: list[CheckResult]  # T-STAT-5: listed with their reason
    without_rule: list[NoRule]


@dataclass
class _Group:
    title: Message
    description: Message | None = None
    rules: list[str] = field(default_factory=list)
    remediation: list[str] = field(default_factory=list)
    paths: list[PathAssessment] = field(default_factory=list)
    contributing: list[Contribution] = field(default_factory=list)
    related: list[tuple[_Group, str | None]] = field(default_factory=list)  # other groups about the same path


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
    cases += weak_hashing_cases(cases)
    groups: dict[object, _Group] = {}
    without_rule: list[NoRule] = []
    issues = {(c.check_id, c.target_path) for c in cases if c.outcome == "issue"}
    for case in cases:
        try:
            assessed = assess(case)
            _add(groups, case, assessed, issues)
        except RuleMissingError as error:
            without_rule.append(NoRule(case.check_id, case.target_path, case.message, _say(error.reason), tuple(case.notes)))
    _add_denied(groups, denied_with_500 or {}, without_rule)
    _link_weak_hashing(groups)
    not_applicable = [result for result in results if result.outcome == "not_applicable"]
    return Assessment([_finding(group, now) for group in groups.values()], not_applicable, without_rule)


def _identity(case: Case) -> tuple[str, str]:
    return case.check_id, case.message.model_dump_json()


def _new_group(problem: Problem, **params: list[str]) -> _Group:
    return _Group(
        title=_say(f"finding.{problem.name}.title"),
        description=_say(f"finding.{problem.name}.description", **params),
        rules=[problem.grouping],
    )


def _add(groups: dict[object, _Group], case: Case, assessed: PathAssessment, issues: set[tuple[str, str | None]]) -> None:
    if case.outcome != "issue":
        # Not a problem: keep the check's own grouping, but never mix different confidence.
        key = (*_identity(case), assessed.status, assessed.observation_confidence)
        groups.setdefault(key, _Group(case.message)).paths.append(assessed)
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
        _describe_sensitive(group, case)
    elif problem in (_LISTING, _WEAK_HASHING):  # T-GRP-14 and T-GRP-13: one finding per path
        params = {"fields": list(case.message.params["fields"])} if problem is _WEAK_HASHING else {}  # type: ignore[arg-type]
        group = groups.setdefault((problem, case.target_path), _new_group(problem, **params))
        group.remediation += [r for r in problem.remediation if r not in group.remediation]
    elif problem is _REDIRECT:  # T-GRP-15: one finding for the redirect endpoint
        endpoint = urlsplit(case.target_path or "").path
        group = groups.setdefault((problem, endpoint), _Group(title=_say("finding.redirect_allowlist.title"), rules=[problem.grouping]))
        group.remediation += [r for r in problem.remediation if r not in group.remediation]
        group.paths.append(assessed)
        destinations = {p.target_path for p in group.paths}
        group.description = _say("finding.redirect_allowlist.description", count=len(destinations))
        return
    else:
        remediation = problem.remediation
        if problem is _VERSION and ("disclosure.stack_trace", case.target_path) in issues:
            problem = _STACK_TRACE  # the same error page
        group = groups.setdefault(problem, _new_group(problem))
        group.remediation += remediation
    group.paths.append(assessed)


def _sensitive_group(groups: dict[object, _Group], target: str | None) -> _Group:
    """The texts follow in :func:`_describe_sensitive`, because a contribution may come first."""
    key = (_SENSITIVE, target)
    if key not in groups:
        problem = _SENSITIVE_BY_PATH.get(target or "", _SENSITIVE)
        groups[key] = replace(_new_group(problem), remediation=[*problem.remediation])
    return groups[key]


def _describe_sensitive(group: _Group, case: Case) -> None:
    filled = _filled_fields(case)
    if filled is None:
        described = _new_group(_EMPTY_SENSITIVE)
    else:
        names = sorted({last_part(name) for name in filled})
        described = _new_group(_SENSITIVE_BY_PATH.get(case.target_path or "", _SENSITIVE), fields=names)
        if described.description and described.description.key == "finding.user_data.description" and not _has_shapes(case):
            described.description = _say("finding.user_data.description_without_shapes", fields=names)
    group.title, group.description = described.title, described.description


# Labels that say no shape is known (D32): evidence from before D32, or no text value.
_NO_SHAPE = frozenset({"not_recorded", "no_text_value"})


def _has_shapes(case: Case) -> bool:
    """At least one filled field has a real shape label, so the report may say that shapes were recorded."""
    rows = [note for note in case.notes if note.key == "note.field_row.filled"]
    return any(set(row.params["shapes"]) - _NO_SHAPE for row in rows)  # type: ignore[arg-type]


def _link_weak_hashing(groups: dict[object, _Group]) -> None:
    """T-GRP-13: the weak-hashing finding and the finding about the exposed fields name each other."""
    for key, group in groups.items():
        if isinstance(key, tuple) and key and key[0] is _WEAK_HASHING:
            other = groups.get((_SENSITIVE, key[1]))
            if other is not None:
                group.related.append((other, key[1]))
                other.related.append((group, key[1]))


def _contribution(case: Case) -> Contribution:
    return Contribution(target_path=str(case.target_path), message=case.message, evidence_id=list(case.evidence_ids))


def _add_denied(groups: dict[object, _Group], denied: Mapping[str, Collection[str]], without_rule: list[NoRule]) -> None:
    """T-GRP-6: access is denied with 500 instead of 403. This is not a server failure."""
    message = _say("contribution.denied_with_500")
    group = groups.get(_STACK_TRACE)
    for target, evidence_ids in denied.items():
        if group is None:
            without_rule.append(NoRule("T-GRP-6", target, message, _say("norule.no_finding")))
            continue
        group.contributing.append(Contribution(target_path=target, message=message, evidence_id=sorted(evidence_ids)))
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
        description=group.description,
        timestamp=now,
        paths=group.paths,
        contributing=group.contributing,
        remediation=list(dict.fromkeys(group.remediation)),
        related=[RelatedFinding(title=other.title, target_path=target) for other, target in group.related],
    )
