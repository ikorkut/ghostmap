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


class NotOnList(_Model):
    """A finding that answers no challenge. A person decides whether it is real."""

    title: Message
    check_id: str
    target_path: str | None
    verdict: Literal["real", "false_alarm", "pending"]
    note: str | None


class AccuracySection(_Model):
    label: Literal["development", "official"]
    reference_sha256: str
    juice_shop_version: str
    total: int
    counts: dict[Result, int]
    out_of_scope_by_reason: dict[str, int]
    challenges: list[ChallengeResult]
    not_on_list: list[NotOnList]
