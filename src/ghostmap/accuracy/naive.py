"""Two simulated naive scanners on the same stored responses (D28). Sends nothing.

(a) naive-judging: no trust layer, no canaries. Every 200 answer means "exists"; every ``issue`` of a check on a path is
    one finding.
(b) naive-context: as (a), and every ``not_applicable`` result is reported as an issue too.

A candidate is only a false alarm after İdil decided so (``docs/accuracy/naive-review-<run>.json``); she may also decide
that a candidate is a duplicate of a GhostMap finding.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict

from ghostmap.checks.legacy import with_message
from ghostmap.evidence import CHAIN_FILE
from ghostmap.i18n import load
from ghostmap.models import CheckResult, Message
from ghostmap.report.accuracy_section import AccuracySection, NaiveSummary
from ghostmap.report.build import Report

Decision = Literal["false_alarm", "duplicate"]
Variant = Literal["naive_judging", "naive_context"]
Kind = Literal["exists", "issue", "not_applicable"]
Class = Literal["existence_claim", "same_as_ghostmap", "duplicate", "dropped_by_trust", "false_alarm_candidate"]
CLASSES: tuple[Class, ...] = (
    "same_as_ghostmap", "duplicate", "dropped_by_trust", "existence_claim", "false_alarm_candidate",
)  # fmt: skip


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class NaiveFinding(_Model):
    kind: Kind
    check_id: str | None  # None for "exists"
    target_path: str
    evidence_ids: list[str]
    naive_class: Class
    reason: Message | None  # why it is a false-alarm candidate
    decision: Decision | None = None  # İdil's decision on a candidate
    note: str | None = None


class ReviewDecision(_Model):
    kind: Kind
    check_id: str | None
    target_path: str
    decision: Decision
    note: str


class Review(_Model):
    """İdil's decision on every false-alarm candidate of one run."""

    run: str
    decided_by: str
    date: str
    decisions: list[ReviewDecision]


class NaiveResult(_Model):
    run: str
    description: dict[Variant, Message]
    findings: dict[Variant, list[NaiveFinding]]
    summaries: list[NaiveSummary]


def simulate(report: Report, folder: Path, review: Review | None = None) -> NaiveResult:
    records = [json.loads(line) for line in (folder / CHAIN_FILE).read_bytes().splitlines()]
    attempts = [r for r in records if r["type"] == "attempt"]
    canaries = {r["payload"]["request_target"] for r in attempts if r["payload"]["role"].endswith("canary")}
    seen: dict[str, set[str]] = {}
    for record in attempts:
        seen.setdefault(record["payload"]["request_target"], set()).add(record["evidence_id"])
    results = [with_message(CheckResult(**r["payload"])) for r in records if r["type"] == "check"]
    home = json.loads((folder / "collection.json").read_bytes())["index_sha256"]

    judging = _existence(records, home) + _from_checks(results, "issue", canaries, seen, report)
    context = judging + _from_checks(results, "not_applicable", canaries, seen, report)
    findings: dict[Variant, list[NaiveFinding]] = {"naive_judging": judging, "naive_context": context}
    if review is not None and review.run != report.run.name:
        raise ValueError(f"the review is for {review.run}, not for {report.run.name}")
    if review is not None:
        findings = {variant: _decided(items, review) for variant, items in findings.items()}
    return NaiveResult(
        run=report.run.name,
        description={variant: Message(key=f"ui.accuracy.naive.{variant}", params={}) for variant in findings},
        findings=findings,
        summaries=[_summary(variant, items, reviewed=review is not None) for variant, items in findings.items()],
    )


def _decided(items: list[NaiveFinding], review: Review) -> list[NaiveFinding]:
    """Every candidate must have a decision, and every decision a candidate. A duplicate is counted as one."""
    decisions = {(d.kind, d.check_id, d.target_path): d for d in review.decisions}
    candidates = {(f.kind, f.check_id, f.target_path) for f in items if f.naive_class == "false_alarm_candidate"}
    if candidates - set(decisions):
        raise ValueError(f"the review has no decision for {len(candidates - set(decisions))} candidates")
    found = []
    for f in items:
        d = decisions.get((f.kind, f.check_id, f.target_path))
        if f.naive_class == "false_alarm_candidate" and d is not None:
            naive_class = "duplicate" if d.decision == "duplicate" else f.naive_class
            f = f.model_copy(update={"naive_class": naive_class, "decision": d.decision, "note": d.note})
        found.append(f)
    return found


def load_review(path: Path) -> Review | None:
    return Review.model_validate(json.loads(path.read_bytes())) if path.exists() else None


def _existence(records: list[dict], home: str) -> list[NaiveFinding]:
    """One "exists" claim for every path of the application that answered 200."""
    answers: dict[str, list[dict]] = {}
    for record in records:
        payload = record["payload"]
        if record["type"] == "attempt" and payload["role"] in ("probe", "source_map") and payload["status_code"] == 200:
            answers.setdefault(payload["request_target"], []).append(record)
    found = []
    for path, seen in answers.items():
        prints = [r["payload"].get("fingerprint") or {} for r in seen]
        same = any(home in (p.get("sha256"), p.get("normalized_sha256")) for p in prints)
        found.append(
            NaiveFinding(
                kind="exists", check_id=None, target_path=path, evidence_ids=[r["evidence_id"] for r in seen],
                naive_class="false_alarm_candidate" if same else "existence_claim",
                reason=Message(key="ui.accuracy.naive.reason.same_bytes_as_home_page", params={}) if same else None,
            )  # fmt: skip
        )
    return found


def _from_checks(
    results: list[CheckResult], outcome: str, canaries: set[str], seen: dict[str, set[str]], report: Report
) -> list[NaiveFinding]:
    """One naive finding per check and path. Its evidence IDs are those of the check that belong to this path."""
    # Potential findings are reported too (D28, changed 2026-12-18).
    shown = [*report.findings, *report.potential]
    deciding = {(f.check_id, f.target_path) for f in shown}
    reported = {(p.check_id, p.target_path) for f in shown for p in f.paths}
    reported |= {(_contribution_check(c.message.key), c.target_path) for f in shown for c in f.contributing}
    found = []
    for result in results:
        if result.outcome != outcome:
            continue
        for path in result.affected:
            if path in canaries:  # a naive scanner sends no canaries
                continue
            key = (result.check_id, path)
            evidence = [i for i in result.evidence_ids if i in seen.get(path, set())] or list(result.evidence_ids)
            if outcome == "not_applicable":
                naive_class: Class = "false_alarm_candidate"
                reason = Message(key="ui.accuracy.naive.reason.not_applicable_here", params={"check": result.check_id})
            else:
                naive_class = "dropped_by_trust"
                if key in reported:
                    naive_class = "same_as_ghostmap" if key in deciding else "duplicate"
                reason = None
            found.append(
                NaiveFinding(
                    kind=outcome, check_id=result.check_id, target_path=path, evidence_ids=evidence,
                    naive_class=naive_class, reason=reason,
                )  # fmt: skip
            )
    return found


def markdown(result: NaiveResult, section: AccuracySection) -> str:
    """The details document: what each variant does, the counts, and every false-alarm candidate with its evidence."""
    text = load("en").text
    lines = [f"# Simulated naive scanners: {result.run}", ""]
    lines += ["Generated by `ghostmap measure --naive` (D28). No request was sent.", ""]
    lines += [f"GhostMap reported {section.ghostmap_reported} findings and potential findings.", ""]
    lines += [f"{text(section.ghostmap_verdict())}", ""]
    for summary in result.summaries:
        lines += [f"## {summary.variant}", "", text(result.description[summary.variant]), "", f"- reported: {summary.total}"]
        lines += [f"- {name}: {count}" for name, count in summary.by_class.items()]
        approved = "review pending" if summary.false_alarms is None else str(summary.false_alarms)
        lines += [f"- false alarms decided by İdil: {approved}", ""]
    lines += ["## False-alarm candidates", "", "| Kind | Check | Path | Evidence | Reason | Decision | Note |"]
    lines.append("|---|---|---|---|---|---|---|")
    for f in result.findings["naive_context"]:
        if f.reason is not None:
            check = f"`{f.check_id}`" if f.check_id else "–"
            decided = f"{f.decision} | {f.note}" if f.decision else "pending | –"
            lines.append(f"| {f.kind} | {check} | `{f.target_path}` | {', '.join(f.evidence_ids)} | {text(f.reason)} | {decided} |")
    return "\n".join(lines) + "\n"


def _contribution_check(key: str) -> str:
    """The check behind a contributing message, for example check.cors.any_origin -> cors.allow_origin."""
    return {
        "check.cors.any_origin": "cors.allow_origin",
        "check.disclosure.cache_unprotected": "disclosure.cache_control",
    }.get(key, key)


def _summary(variant: Variant, items: list[NaiveFinding], reviewed: bool) -> NaiveSummary:
    counts = Counter(f.naive_class for f in items)
    return NaiveSummary(
        variant=variant,
        total=len(items),
        by_class={c: counts.get(c, 0) for c in CLASSES},
        false_alarms=sum(f.decision == "false_alarm" for f in items) if reviewed else None,
    )
