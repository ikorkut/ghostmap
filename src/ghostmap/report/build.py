"""Collect everything the report shows in one model. JSON and HTML are made from the same model.

The model is an allow-list: bodies, header values, page titles, code snippets and details of the computer are not in it.
Texts are message keys with parameters (D24).
"""

from __future__ import annotations

import json
import re
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from ghostmap.assessment import assess_evidence
from ghostmap.evidence import CHAIN_FILE, verify
from ghostmap.extractor import derived_from
from ghostmap.models import Category, CheckResult, Confidence, Finding, Message, SourceLocation
from ghostmap.standard_paths import source_kind
from ghostmap.trust import Assessment

SCHEMA_VERSION = "1"
_RUN_NAME = re.compile(r"\d{4}-\d{2}-\d{2}-[a-z0-9]+(?:-[a-z0-9]+)*")  # also keeps the output inside reports/
_IMPACTS = ("high", "medium", "low")
# What GhostMap does not test by design: one sentence for each reason code of the accuracy measurement.
NOT_TESTED = (
    "ui.limit.not_tested.needs_session", "ui.limit.not_tested.needs_write_method", "ui.limit.not_tested.needs_payload",
    "ui.limit.not_tested.needs_active_attack", "ui.limit.not_tested.needs_guessed_value",
    "ui.limit.not_tested.needs_other_tool", "ui.limit.not_tested.needs_human_analysis",
    "ui.limit.not_tested.needs_outside_source",
)  # fmt: skip


class ReportError(ValueError):
    """No report can be made from this folder."""


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True)


class RunInfo(_Model):
    name: str
    kind: Literal["trial", "official"]
    target: str
    status: str
    stop_reason: str | None
    started: datetime
    ended: datetime
    requests_used: int
    request_budget: int
    tool_version: str
    scan_commit: str | None
    report_commit: str | None
    baseline_check: str
    scripts_match_approval: bool


class EvidenceInfo(_Model):
    folder: str
    records: int
    head_hash: str
    verification: Literal["valid"]
    compared_with_external_head: bool
    late_redactions: int


class ImpactCounts(_Model):
    high: int
    medium: int
    low: int

    @property
    def total(self) -> int:
        return self.high + self.medium + self.low


class Summary(_Model):
    findings: ImpactCounts
    potential: ImpactCounts
    false_alarms_avoided: int
    checks_passed: int  # one check on one path each
    checks_inconclusive: int
    checks_not_applicable: int
    without_rule: int
    scripts_read: int
    candidates: int
    approved_requests: int
    approved_requests_probed: int


class NotApplicable(_Model):
    check_id: str
    message: Message
    paths: list[str]


class WithoutRule(_Model):
    check_id: str
    target_path: str | None
    message: Message
    reason: Message
    notes: list[Message] = []


class SurfaceItem(_Model):
    """One address found in the JavaScript."""

    request_target: str
    category: Category
    methods: list[str]
    parametric: bool
    confidence: Confidence
    noise_rule: str | None
    probed: bool
    not_probed_reasons: list[str]
    runtime_params_omitted: bool
    source: list[SourceLocation]


class AttackSurface(_Model):
    by_category: dict[str, int]
    probed_by_category: dict[str, int]
    items: list[SurfaceItem]
    not_extractable: list[SourceLocation]


class Report(_Model):
    schema_version: str
    run: RunInfo
    evidence: EvidenceInfo
    summary: Summary
    findings: list[Finding]  # highest impact first
    potential: list[Finding]
    false_alarms: list[Finding]
    passed: list[Finding]
    inconclusive: list[Finding]
    not_applicable: list[NotApplicable]
    without_rule: list[WithoutRule]
    attack_surface: AttackSurface
    limitations: list[Message]


def build_report(folder: Path, expected_head: str | None = None, report_commit: str | None = None) -> Report:
    checked = verify(folder, expected_head)
    if checked.status != "valid" or checked.head is None:
        raise ReportError(f"the evidence is {checked.status}; see: ghostmap verify")
    records = [json.loads(line) for line in (folder / CHAIN_FILE).read_bytes().splitlines()]
    if not any(record["type"] == "check" for record in records):
        raise ReportError("this evidence has no check results, so there is nothing to judge")
    assessment = assess_evidence(folder, expected_head)
    collection = _read(folder, "collection.json")
    approved = _read(folder, "approved_probes.json")
    robots = _read(folder, "robots.json")["candidates"] if (folder / "robots.json").exists() else []
    surface = _surface(_read(folder, "extraction.json"), records, robots)
    run = _run_info(records, report_commit)

    by_status = {status: [f for f in assessment.findings if f.status == status] for status in _statuses(assessment)}
    findings = _by_impact(by_status.get("finding", []))
    potential = _by_impact(by_status.get("potential", []))
    evidence = EvidenceInfo(
        folder=f"evidence/raw/{run.name}",
        records=checked.records,
        head_hash=checked.head,
        verification="valid",
        compared_with_external_head=expected_head is not None,
        late_redactions=checked.late_redactions,
    )
    requests = {entry["request"] for entry in [*approved["requests"], *approved.get("standard_requests", [])]}
    summary = Summary(
        findings=_counts(findings),
        potential=_counts(potential),
        false_alarms_avoided=len(by_status.get("false_alarm", [])),
        checks_passed=sum(len(finding.paths) for finding in by_status.get("pass", [])),
        checks_inconclusive=sum(len(finding.paths) for finding in by_status.get("inconclusive", [])),
        checks_not_applicable=sum(len(result.affected) for result in assessment.not_applicable),
        without_rule=len(assessment.without_rule),
        scripts_read=len(collection["files"]),
        candidates=len(surface.items),
        approved_requests=len(requests),
        approved_requests_probed=len({item.request_target for item in surface.items if item.probed} & requests),
    )
    return Report(
        schema_version=SCHEMA_VERSION,
        run=run,
        evidence=evidence,
        summary=summary,
        findings=findings,
        potential=potential,
        false_alarms=by_status.get("false_alarm", []),
        passed=by_status.get("pass", []),
        inconclusive=by_status.get("inconclusive", []),
        not_applicable=[_not_applicable(result) for result in assessment.not_applicable],
        without_rule=[
            WithoutRule(check_id=c.check_id, target_path=c.target_path, message=c.message, reason=c.reason, notes=list(c.notes))
            for c in assessment.without_rule
        ],
        attack_surface=surface,
        limitations=_limitations(surface, len(collection["skipped"]), evidence),
    )


def _read(folder: Path, name: str) -> Any:
    return json.loads((folder / name).read_bytes())


def _statuses(assessment: Assessment) -> set[str]:
    return {finding.status for finding in assessment.findings}


def _by_impact(findings: list[Finding]) -> list[Finding]:
    """High first. Within one level, the finding with more affected paths comes first."""
    return sorted(findings, key=lambda f: (_IMPACTS.index(f.impact), -len(f.paths), f.title.key))


def _counts(findings: list[Finding]) -> ImpactCounts:
    found = Counter(finding.impact for finding in findings)
    return ImpactCounts(high=found["high"], medium=found["medium"], low=found["low"])


def _not_applicable(result: CheckResult) -> NotApplicable:
    if result.message is None:
        raise ReportError(f"{result.check_id}: the check result has no message key")
    return NotApplicable(check_id=result.check_id, message=result.message, paths=result.affected)


def _run_info(records: list[dict[str, Any]], report_commit: str | None) -> RunInfo:
    start, end = records[0]["payload"], records[-1]["payload"]
    if not _RUN_NAME.fullmatch(start["run"]):
        raise ReportError("the evidence has an invalid run name")
    payload = {record["type"]: record["payload"] for record in records}
    return RunInfo(
        name=start["run"],
        kind=start["kind"],
        target=start["target"],
        status=end["status"],
        stop_reason=end.get("stop_reason"),
        started=records[0]["timestamp"],
        ended=records[-1]["timestamp"],
        requests_used=end["requests_used"],
        request_budget=start["request_budget"],
        tool_version=start["tool_version"],
        scan_commit=start["git_commit"],
        report_commit=report_commit,
        baseline_check=payload["baseline_check"]["result"],
        scripts_match_approval=payload["manifest_check"]["matches"],
    )


def _surface(
    extraction: dict[str, Any], records: list[dict[str, Any]], robots: list[dict[str, Any]] | None = None
) -> AttackSurface:
    """``robots``: paths named in robots.txt (D36). Inventory only; a path that is already listed stays as it is."""
    observed = {r["payload"]["request_target"]: r["payload"] for r in records if r["type"] == "observation"}
    known = {candidate["request_target"] for candidate in extraction["candidates"]}
    named = [c | {"probe_notes": []} for c in robots or [] if c["request_target"] not in known]
    for candidate in named:
        observed.setdefault(candidate["request_target"], {"status": "not_probed", "not_probed_reasons": candidate["probe_block_reasons"]})
    items = []
    for candidate in [*extraction["candidates"], *named]:
        observation = observed.get(candidate["request_target"], {})
        items.append(
            SurfaceItem(
                request_target=candidate["request_target"],
                category=candidate["category"],
                methods=candidate["http_methods"],
                parametric=candidate["parametric"],
                confidence=candidate["extraction_confidence"],
                noise_rule=candidate["noise_rule"],
                probed=observation.get("status") == "probed",
                not_probed_reasons=[
                    reason.replace("-", "_").replace(" ", "_") for reason in observation.get("not_probed_reasons", [])
                ],
                runtime_params_omitted=bool(candidate["probe_notes"]),
                source=[_location(source, candidate["request_target"], extraction["candidates"]) for source in candidate["sources"]],
            )
        )
    return AttackSurface(
        by_category=dict(Counter(item.category for item in items)),
        probed_by_category=dict(Counter(item.category for item in items if item.probed)),
        items=items,
        not_extractable=[_location(route) for route in extraction["unextractable"]],
    )


def _location(source: dict[str, Any], target: str | None = None, candidates: list[dict[str, Any]] | None = None) -> SourceLocation:
    origin = derived_from(target, source, candidates) if target is not None and candidates else None
    return SourceLocation(file_url=source["file_url"], offset=source["offset"], derived_from=origin, **source_kind(source))


def _limitations(surface: AttackSurface, scripts_skipped: int, evidence: EvidenceInfo) -> list[Message]:
    def say(key: str, **params: int) -> Message:
        return Message(key=f"ui.limit.{key}", params=params)

    found = [say("no_session"), say("read_only"), say("only_javascript"), say("values_not_stored"), say("no_origin")]
    found += [say("source_map_once"), say("stable_is_not_certain"), say("no_js_observations")]
    found += [Message(key=key, params={}) for key in NOT_TESTED]
    found.append(say("listed_files_not_requested"))  # D29
    counted = {
        "parametric": sum(item.parametric for item in surface.items),
        "runtime_params": sum(item.probed and item.runtime_params_omitted for item in surface.items),
        "not_extractable": len(surface.not_extractable),
        "scripts_skipped": scripts_skipped,
    }
    found += [say(key, count=count) for key, count in counted.items() if count]
    if surface.not_extractable:  # D37: GhostMap never runs the target's code
        found.append(say("runtime_routes"))
    if not evidence.compared_with_external_head:
        found.append(say("no_external_head"))
    return found
