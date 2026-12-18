"""Data of the accuracy section. Neutral on purpose: the report shows it, but never imports the measuring code (D27)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict

from ghostmap.models import Message

Result = Literal["found", "found_in_inventory", "found_first_step", "missed", "out_of_scope", "not_counted"]
RESULTS: tuple[Result, ...] = ("found", "found_in_inventory", "found_first_step", "missed", "out_of_scope", "not_counted")


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class ChallengeResult(_Model):
    key: str
    name: str
    difficulty: int
    in_scope: bool
    result: Result
    reason_codes: list[str]  # of the reference list (out of scope)
    why_missed: list[Message]  # read from the evidence; for a first step that was not shown too
    first_step: Literal["shown", "not_shown"] | None
    # "found" only: shown by a finding, or only by a potential finding; then whether a person confirmed it.
    found_as: Literal["finding", "potential"] | None = None
    human_verdict: bool = False


class NotOnList(_Model):
    """A finding that answers no challenge. A person decides whether it is real."""

    title: Message
    check_id: str
    target_path: str | None
    verdict: Literal["real", "false_alarm", "pending"]
    note: str | None


class NaiveSummary(_Model):
    """Counts of one simulated naive scanner (D28). ``false_alarms`` is None until İdil reviewed the candidates."""

    variant: Literal["naive_judging", "naive_context"]
    total: int
    by_class: dict[str, int]
    false_alarms: int | None


class AccuracySection(_Model):
    label: Literal["development", "official"]
    reference_sha256: str
    juice_shop_version: str
    total: int
    counts: dict[Result, int]
    out_of_scope_by_reason: dict[str, int]
    challenges: list[ChallengeResult]
    not_on_list: list[NotOnList]
    ghostmap_reported: int  # findings and potential findings
    naive: list[NaiveSummary] = []
    runtime_routes: list[Message] = []  # D37: missed because the route is built at runtime
    shared_first_steps: list[Message] = []  # several first steps that come from one observation
    rule_changes: list[Message] = []
    notes: list[Message] = []  # from the verdict file
    conditions: list[Message] = []  # run conditions a person recorded; not in the sealed evidence (D38)  # rules changed after a development measurement, said openly

    def ghostmap_verdict(self) -> Message:
        """How many of GhostMap's findings are real: matched challenges plus findings off the list judged real."""
        if any(n.verdict == "pending" for n in self.not_on_list):
            return Message(key="ui.accuracy.naive.verdicts_pending", params={})
        off_list = sum(n.verdict == "real" for n in self.not_on_list)
        matched = self.ghostmap_reported - len(self.not_on_list)
        params = {"real": matched + off_list, "total": self.ghostmap_reported, "off_list": off_list, "matched": matched}
        return Message(key="ui.accuracy.naive.ghostmap_real", params=params)
