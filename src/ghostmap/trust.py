"""Trust engine: turns check results into findings.

It answers three separate questions about each case (one check on one path):

1. How sure are we that the observation is right?  -> observation confidence
2. How much does it matter in this context?        -> impact
3. What do we report?                              -> status

The rules are İdil's own design. This module only contains the structure: until a rule is written, it
raises ``RuleMissingError``. It never falls back to a default judgement.
"""

from __future__ import annotations

from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime

from ghostmap.models import (
    Candidate,
    Category,
    CheckOutcome,
    CheckResult,
    Confidence,
    Finding,
    FindingStatus,
    Impact,
    Observation,
    ObservationConfidence,
    SourceLocation,
    Stability,
)


class RuleMissingError(NotImplementedError):
    """A trust rule has not been written yet."""


@dataclass(frozen=True)
class PathFacts:
    """What is known about a probed path. Facts only."""

    category: Category
    extraction_confidence: Confidence
    status_codes: tuple[int, ...]  # one per answered attempt
    stability: Stability
    matches_default_response: bool | None
    notes: tuple[str, ...]
    sources: tuple[SourceLocation, ...]


@dataclass(frozen=True)
class Case:
    """One check result for one path: the input of every rule."""

    check_id: str
    outcome: CheckOutcome
    summary: str
    context: tuple[str, ...]
    target_path: str | None  # None: the check saw no suitable response
    evidence_ids: tuple[str, ...]
    path: PathFacts | None  # None for "/", canaries and the source map address
    other_issues: frozenset[str]  # other checks with an issue on the same path


# --- rules: each one returns its answer and the reason in words -----------------------------------------


def observation_confidence(case: Case) -> tuple[ObservationConfidence, str]:
    # TODO(idil): rule
    raise RuleMissingError("observation_confidence")


def contextual_impact(case: Case) -> tuple[Impact, str]:
    # TODO(idil): rule
    raise RuleMissingError("contextual_impact")


def final_status(case: Case, confidence: ObservationConfidence, impact: Impact) -> tuple[FindingStatus, str]:
    # TODO(idil): rule
    raise RuleMissingError("final_status")


def remediation(case: Case, status: FindingStatus) -> str:
    # TODO(idil): rule
    raise RuleMissingError("remediation")


@dataclass(frozen=True)
class Rules:
    """The rules in use. Tests replace them to check the structure without İdil's rules."""

    confidence: Callable[[Case], tuple[ObservationConfidence, str]] = observation_confidence
    impact: Callable[[Case], tuple[Impact, str]] = contextual_impact
    status: Callable[[Case, ObservationConfidence, Impact], tuple[FindingStatus, str]] = final_status
    remediation: Callable[[Case, FindingStatus], str] = remediation


# --- structure ------------------------------------------------------------------------------------------


def path_facts(observation: Observation, candidate: Candidate) -> PathFacts:
    return PathFacts(
        category=observation.category,
        extraction_confidence=observation.extraction_confidence,
        status_codes=tuple(a.status_code for a in observation.attempts if a.status_code is not None),
        stability=observation.stability,
        matches_default_response=observation.matches_default_response,
        notes=tuple(observation.notes),
        sources=tuple(SourceLocation(file_url=s.file_url, offset=s.offset) for s in candidate.sources),
    )


def build_cases(
    results: Iterable[CheckResult],
    facts: Mapping[str, PathFacts],
    evidence: Mapping[str, Collection[str]],
) -> list[Case]:
    """Split grouped check results into one case per path.

    ``evidence`` has the evidence IDs of every path, including "/" and canaries. A path without
    evidence of its own is an error: a case must never show the evidence of another path, or none.
    """
    results = list(results)
    issues: dict[str, set[str]] = {}
    for result in results:
        if result.outcome == "issue":
            for target in result.affected:
                issues.setdefault(target, set()).add(result.check_id)

    cases = []
    for result in results:
        targets: list[str | None] = [*result.affected] or [None]
        for target in targets:
            own = evidence.get(target, ()) if target is not None else ()
            evidence_ids = tuple(i for i in result.evidence_ids if i in own)
            if target is not None and not evidence_ids:
                raise ValueError(f"{result.check_id}: no evidence for {target}")
            cases.append(
                Case(
                    check_id=result.check_id,
                    outcome=result.outcome,
                    summary=result.summary,
                    context=tuple(result.context),
                    target_path=target,
                    evidence_ids=evidence_ids,
                    path=facts.get(target) if target is not None else None,
                    other_issues=frozenset(issues.get(target or "", set()) - {result.check_id}),
                )
            )
    return cases


def assess(case: Case, now: datetime, rules: Rules | None = None) -> Finding:
    """Apply the rules in a fixed order. The rationale contains the reason of every rule."""
    rules = rules or Rules()
    confidence, why_confidence = rules.confidence(case)
    impact, why_impact = rules.impact(case)
    status, why_status = rules.status(case, confidence, impact)
    return Finding(
        check_id=case.check_id,
        timestamp=now,
        target_path=case.target_path,
        source=list(case.path.sources) if case.path else [],
        evidence_summary="; ".join([case.summary, *case.context]),
        evidence_id=list(case.evidence_ids),
        observation_confidence=confidence,
        impact=impact,
        status=status,
        rationale=f"Confidence: {why_confidence}. Impact: {why_impact}. Status: {why_status}.",
        remediation=rules.remediation(case, status),
    )
