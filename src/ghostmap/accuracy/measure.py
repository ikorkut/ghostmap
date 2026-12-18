"""Compare a finished run with the frozen reference list (backlog item 2, D27).

Sends nothing. Everything comes from the sealed evidence and from the report model built from it. Why a challenge was
missed is read from the evidence, never typed by hand.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Collection, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from ghostmap.accuracy.reference import Challenge, Expectation, Reference, digest
from ghostmap.checks import MODULES
from ghostmap.evidence import CHAIN_FILE
from ghostmap.models import Finding, Message
from ghostmap.report.accuracy_section import RESULTS, AccuracySection, ChallengeResult, NotOnList
from ghostmap.report.build import Report

Label = Literal["development", "official"]
KNOWN_CHECKS = frozenset(check_id for module in MODULES for check_id in module.CHECK_IDS)
# Only to name the reason of a miss: paths defined by a standard
# (RFC 8615 /.well-known/, the Prometheus convention /metrics).
STANDARD_PATHS = ("/.well-known/", "/metrics")
SUCCESS = range(200, 400)  # a redirect counts: the redirect challenge is answered with 302


class MeasureError(ValueError):
    """The run cannot be measured like this."""


class Verdict(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    title: str  # message key of the finding title
    target_path: str | None
    verdict: Literal["real", "false_alarm"]
    note: str


# A fixed text a verdict file may add to the accuracy section (İdil, 2026-12-18).
RunNote = Literal["ui.accuracy.note.outdated_allowlist_potential"]
# What a person saw around the run, outside the sealed evidence (İdil, 2026-12-18; D38). Fixed texts only.
RunCondition = Literal[
    "ui.run_condition.bridged_vm",
    "ui.run_condition.loopback_only",
    "ui.run_condition.no_route_before",
    "ui.run_condition.ipv4_checked_after",
    "ui.run_condition.routes_back_after",
    "ui.run_condition.second_start_refused",
    "ui.run_condition.offline_tools_after",
    "ui.run_condition.score_board_kept",
]


class Verdicts(BaseModel):
    """A person's judgement of every finding that answers no challenge (docs/accuracy/verdicts-<run>.json)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    run: str
    decided_by: str
    date: str
    verdicts: list[Verdict]
    # Notes the person adds to the accuracy section; fixed texts only, they never change a count.
    notes: list[RunNote] = []
    conditions: list[RunCondition] = []


_FILE_NAME = re.compile(r"[^/.][^/]*\.[A-Za-z0-9]+")


def folder_key(path: str | None) -> str | None:
    """``/ftp/`` and ``/ftp`` are the same folder entry (İdil, 2026-12-17). Only for folders: a path whose last segment
    is a file name, or that has a query, is compared exactly. Used only here; detection never changes (D27)."""
    if path is None or "?" in path or path == "/":
        return path
    trimmed = path.rstrip("/") or "/"
    return path if _FILE_NAME.fullmatch(trimmed.rsplit("/", 1)[-1]) else trimmed


def _same_place(path: str | None, paths: list[str]) -> bool:
    return folder_key(path) in {folder_key(p) for p in paths}


@dataclass(frozen=True)
class _Facts:
    """What the run shows, taken from the report and from the observation and attempt records.

    ``status_codes``: every request to a path of the application (probes, the source map), not canaries.
    """

    report: Report
    observations: dict[str, dict[str, Any]]
    status_codes: dict[str, list[int | None]]

    @property
    def shown(self) -> list[tuple[Finding, str, str | None]]:
        return [(f, p.check_id, p.target_path) for f in [*self.report.findings, *self.report.potential] for p in f.paths]

    def item(self, path: str) -> Any:
        return next((i for i in self.report.attack_surface.items if folder_key(i.request_target) == folder_key(path)), None)

    def codes(self, path: str) -> list[int | None]:
        same = [found for target, found in self.status_codes.items() if folder_key(target) == folder_key(path)]
        return [code for found in same for code in found]

    def answered(self, path: str) -> bool:
        return any(code in SUCCESS for code in self.codes(path))

    def default_answer(self, path: str) -> bool:
        alarms = [p.target_path for f in self.report.false_alarms for p in f.paths if p.target_path]
        seen = [o for target, o in self.observations.items() if folder_key(target) == folder_key(path)]
        return _same_place(path, alarms) or any(o.get("matches_default_response") is True for o in seen)

    def inconclusive(self, path: str) -> bool:
        return _same_place(path, [p.target_path for f in self.report.inconclusive for p in f.paths if p.target_path])


# Rules that were changed after a development measurement had shown a challenge as missed. Said in every report.
RULE_CHANGES = ("ui.accuracy.rule_change.d11",)


def measure(
    report: Report, evidence_folder: Path, reference: Reference, label: Label, verdicts: Verdicts | None = None
) -> AccuracySection:
    if label == "official" and report.run.kind != "official":
        raise MeasureError("only an official run can give the official numbers; use --label development")
    if verdicts is not None and verdicts.run != report.run.name:
        raise MeasureError(f"the verdicts are for {verdicts.run}, not for {report.run.name}")
    facts = _read_facts(report, evidence_folder)
    real = {(v.title, v.target_path) for v in (verdicts.verdicts if verdicts else []) if v.verdict == "real"}
    results = [_judge(challenge, facts, real) for challenge in reference.challenges]
    counted = [c for c in reference.challenges if c.counted]
    return AccuracySection(
        label=label,
        reference_sha256=digest(reference),
        juice_shop_version=reference.juice_shop.version,
        total=len(reference.challenges),
        counts={result: sum(r.result == result for r in results) for result in RESULTS},
        out_of_scope_by_reason=dict(
            Counter(code for c in counted if c.decision == "out_of_scope" for code in c.reasons).most_common()
        ),
        challenges=results,
        not_on_list=_not_on_list(facts, reference, verdicts),
        ghostmap_reported=len(report.findings) + len(report.potential),
        shared_first_steps=_shared_first_steps(reference, results, facts),
        runtime_routes=_runtime_routes(results),
        rule_changes=[_say(key) for key in RULE_CHANGES],
        notes=[_say(key) for key in (verdicts.notes if verdicts else [])],
        conditions=[_say(key) for key in (verdicts.conditions if verdicts else [])],
    )


def _runtime_routes(results: list[ChallengeResult]) -> list[Message]:
    """D37: in-scope challenges missed because their route is built at runtime (no deobfuscation)."""
    names = [r.name for r in results if r.in_scope and r.result == "missed" and any(
        w.key == "ui.accuracy.miss.unextractable" for w in r.why_missed)]  # fmt: skip
    return [_say("ui.accuracy.runtime_routes", count=len(names), names=", ".join(names))] if names else []


def _shared_first_steps(reference: Reference, results: list[ChallengeResult], facts: _Facts) -> list[Message]:
    """First steps counted for several challenges, but seen in one observation: the reader must not count them twice."""
    shown = {r.key for r in results if r.result == "found_first_step"}
    groups: Counter[tuple[str, str | None, tuple[str, ...]]] = Counter()
    for challenge in reference.challenges:
        step = challenge.first_step
        if challenge.key in shown and step is not None:
            groups[(step.kind, step.check_id, tuple(step.paths))] += 1
    found = []
    for (kind, check, paths), count in groups.items():
        if count < 2:
            continue
        observed = next((p for _, c, p in facts.shown if c == check and _same_place(p, list(paths))), None)
        path = observed or (paths[0] if paths else "")
        if check == "disclosure.directory_listing":
            found.append(_say("ui.accuracy.shared_first_step.directory_listing", count=count, path=path))
        else:
            found.append(_say("ui.accuracy.shared_first_step.generic", count=count, check=check or kind, path=path))
    return found


def load_verdicts(path: Path) -> Verdicts | None:
    return Verdicts.model_validate(json.loads(path.read_bytes())) if path.exists() else None


# --- facts


def _read_facts(report: Report, folder: Path) -> _Facts:
    records = [json.loads(line) for line in (folder / CHAIN_FILE).read_bytes().splitlines()]
    observations = {r["payload"]["request_target"]: r["payload"] for r in records if r["type"] == "observation"}
    codes: dict[str, list[int | None]] = {}
    for record in records:  # every request GhostMap sent to a path of the application; canaries are not such paths
        if record["type"] == "attempt" and not record["payload"]["role"].endswith("canary"):
            codes.setdefault(record["payload"]["request_target"], []).append(record["payload"].get("status_code"))
    return _Facts(report, observations, codes)


# --- judging one challenge


def _judge(challenge: Challenge, facts: _Facts, real: Collection[tuple[str, str | None]] = ()) -> ChallengeResult:
    def result(kind: str, why: Iterable[Message] = (), first: str | None = None, **found: Any) -> ChallengeResult:
        return ChallengeResult(
            key=challenge.key, name=challenge.name, difficulty=challenge.difficulty,
            in_scope=challenge.decision == "in_scope", result=kind, reason_codes=list(challenge.reasons),
            why_missed=_unique(why), first_step=first, **found,
        )  # fmt: skip

    if not challenge.counted:
        return result("not_counted")
    first = None
    if challenge.first_step is not None:
        first = "shown" if _seen(challenge.first_step, facts) else "not_shown"
    if challenge.full is not None:
        if _seen(challenge.full, facts):
            if challenge.full.kind != "finding":
                # docs/accuracy.md: "found" needs a finding or a potential finding that shows the weakness. An answered
                # request or a listed route without one is shown by the attack surface only (corrected 2026-12-18).
                return result("found_in_inventory", first=first)
            return result("found", first=first, **_found_by(challenge.full, facts, real))
        why = _why_not(challenge.full, facts)
        if first == "not_shown":
            why += _why_not(challenge.first_step, facts)  # type: ignore[arg-type]
        return result("found_first_step" if first == "shown" else "missed", why, first)
    if first == "shown":
        return result("found_first_step", first=first)
    return result("out_of_scope", _why_not(challenge.first_step, facts) if challenge.first_step else [], first)


def _unique(messages: Iterable[Message]) -> list[Message]:
    found: list[Message] = []
    for message in messages:
        if message not in found:
            found.append(message)
    return found


def _found_by(expect: Expectation, facts: _Facts, real: Collection[tuple[str, str | None]]) -> dict[str, Any]:
    """A finding shows it, or only potential findings; for these, whether a person's verdict confirmed one of them."""
    matching = [f for f, c, p in facts.shown if c == expect.check_id and (not expect.paths or _same_place(p, expect.paths))]
    if any(f.status == "finding" for f in matching):
        return {"found_as": "finding"}
    return {"found_as": "potential", "human_verdict": any((f.title.key, f.target_path) in real for f in matching)}


def _seen(expect: Expectation, facts: _Facts) -> bool:
    if expect.kind == "finding":
        return any(c == expect.check_id and (not expect.paths or _same_place(p, expect.paths)) for _, c, p in facts.shown)
    if expect.kind == "inventory":
        return any(getattr(facts.item(p), "category", None) == "client_route" for p in expect.paths)
    if expect.kind == "request":
        return any(facts.answered(p) and not facts.default_answer(p) for p in expect.paths)
    return False  # js_observation: D20 does not exist yet


def _say(key: str, **params: int | str | list[str]) -> Message:
    return Message(key=key, params=params)


def _why_not(expect: Expectation, facts: _Facts) -> list[Message]:
    if expect.kind == "js_observation":
        return [_say("ui.accuracy.miss.not_implemented", rule=expect.rule or "")]
    if expect.kind == "finding" and expect.check_id not in KNOWN_CHECKS:
        return [_say("ui.accuracy.miss.no_check", check=expect.check_id or "")]
    if expect.kind == "finding" and not expect.paths:
        return [_say("ui.accuracy.miss.check_found_nothing", check=expect.check_id or "")]
    found: list[Message] = []
    for path in expect.paths:
        found += _path_reasons(path, expect, facts)
    return found


def _path_reasons(path: str, expect: Expectation, facts: _Facts) -> list[Message]:
    item = facts.item(path)
    if expect.kind != "inventory" and facts.codes(path):
        return _after_request(path, expect, facts)
    if item is None:
        if path.startswith(STANDARD_PATHS):
            return [_say("ui.accuracy.miss.not_in_standard_paths", path=path)]
        found = [_say("ui.accuracy.miss.not_extracted", path=path)]
        hidden = len(facts.report.attack_surface.not_extractable)
        if expect.kind == "inventory" and hidden:  # routes whose path is built at runtime (Angular matcher)
            found.append(_say("ui.accuracy.miss.unextractable", count=hidden))
        return found
    if expect.kind == "inventory":
        return [_say("ui.accuracy.miss.other_category", path=path)]
    if not item.probed:
        if "redirect_variant_inventory_only" in item.not_probed_reasons:
            return [_say("ui.accuracy.miss.own_policy", path=path)]
        return [_say("ui.accuracy.miss.not_probed", path=path, reasons=list(item.not_probed_reasons))]
    return _after_request(path, expect, facts)


def _after_request(path: str, expect: Expectation, facts: _Facts) -> list[Message]:
    if not facts.answered(path):
        return [_say("ui.accuracy.miss.not_answered", path=path)]
    if facts.default_answer(path):
        return [_say("ui.accuracy.miss.default_answer", path=path)]
    if facts.inconclusive(path):
        return [_say("ui.accuracy.miss.judged_inconclusive", path=path)]
    return [_say("ui.accuracy.miss.check_found_nothing", check=expect.check_id or "")]


# --- findings without a challenge


def _not_on_list(facts: _Facts, reference: Reference, verdicts: Verdicts | None) -> list[NotOnList]:
    expected = [
        e for c in reference.challenges if c.counted for e in (c.full, c.first_step) if e is not None and e.kind == "finding"
    ]

    def answers(finding: Finding) -> bool:
        return any(
            p.check_id == e.check_id and (not e.paths or _same_place(p.target_path, e.paths))
            for p in finding.paths
            for e in expected
        )

    decided = {(v.title, v.target_path): v for v in (verdicts.verdicts if verdicts else [])}
    found = []
    for finding in [*facts.report.findings, *facts.report.potential]:
        verdict = decided.pop((finding.title.key, finding.target_path), None)  # also used by a challenge (_found_by)
        if answers(finding):
            continue
        found.append(
            NotOnList(
                title=finding.title, check_id=finding.check_id, target_path=finding.target_path,
                verdict=verdict.verdict if verdict else "pending", note=verdict.note if verdict else None,
            )  # fmt: skip
        )
    if decided:
        raise MeasureError(f"{len(decided)} verdict(s) match no finding of this run; the verdict file is out of date")
    return found
