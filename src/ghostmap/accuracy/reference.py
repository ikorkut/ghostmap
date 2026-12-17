"""The frozen reference list: which Juice Shop challenges passive observation can show, and how.

The list was approved line by line by İdil and must not change afterwards. Its SHA-256 is fixed below; a test compares it.
Ground truth from the Juice Shop source may appear in this list, never in GhostMap's rules.

``python -m ghostmap.accuracy.reference > docs/accuracy/reference.md`` writes the readable version.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ghostmap.evidence import canonical_json

REFERENCE_PATH = Path(__file__).resolve().parents[3] / "docs" / "accuracy" / "reference.json"
REFERENCE_SHA256 = "dc5e57e09438faf2282e267550b27bb3f74b2ea7471295b38403c18783a4abd4"

ReasonCode = Literal[
    "needs_session", "needs_write_method", "needs_payload", "needs_active_attack", "needs_guessed_value",
    "needs_other_tool", "needs_human_analysis", "needs_outside_source", "disabled_here",
]  # fmt: skip
ResultType = Literal["found", "found_in_inventory", "found_first_step", "missed", "not_on_list"]
NOT_COUNTED: frozenset[str] = frozenset({"disabled_here"})


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Expectation(_Strict):
    """What a run must show. ``finding``: a finding or potential finding of this check, on these paths if any.
    ``inventory``: a client route with this path in the attack surface. ``request``: an approved request to one of these
    paths that was answered and was not the default answer. ``js_observation``: a rule of D20, which does not exist yet.
    """

    kind: Literal["finding", "inventory", "request", "js_observation"]
    check_id: str | None = None
    paths: list[str] = Field(default_factory=list)
    rule: str | None = None

    @model_validator(mode="after")
    def _complete(self) -> Self:
        needs = {"finding": self.check_id, "inventory": self.paths, "request": self.paths, "js_observation": self.rule}
        if not needs[self.kind]:
            raise ValueError(f"an expectation of kind {self.kind} is incomplete")
        return self


class Challenge(_Strict):
    key: str
    name: str
    category: str
    difficulty: int
    decision: Literal["in_scope", "out_of_scope"]
    reasons: list[ReasonCode]
    note: str
    full: Expectation | None = None
    first_step: Expectation | None = None

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.decision == "in_scope" and (self.reasons or self.full is None):
            raise ValueError(f"{self.key}: in scope needs an expectation and no reason")
        if self.decision == "out_of_scope" and (not self.reasons or self.full is not None):
            raise ValueError(f"{self.key}: out of scope needs a reason and no expectation of the whole challenge")
        if "disabled_here" in self.reasons and (self.reasons != ["disabled_here"] or self.first_step):
            raise ValueError(f"{self.key}: a disabled challenge has no other reason")
        return self

    @property
    def counted(self) -> bool:
        return not NOT_COUNTED & set(self.reasons)


class JuiceShop(_Strict):
    version: str
    sha256: dict[str, str]


class Reference(_Strict):
    schema_version: Literal[1] = 1
    status: str
    juice_shop: JuiceShop
    challenges: list[Challenge]

    @model_validator(mode="after")
    def _unique(self) -> Self:
        keys = [c.key for c in self.challenges]
        if len(keys) != len(set(keys)):
            raise ValueError("a challenge is listed twice")
        return self

    def by_key(self) -> dict[str, Challenge]:
        return {c.key: c for c in self.challenges}


def digest(reference: Reference) -> str:
    return hashlib.sha256(canonical_json(reference.model_dump(mode="json"))).hexdigest()


def load(path: Path = REFERENCE_PATH, *, frozen: str | None = REFERENCE_SHA256) -> Reference:
    """Read the list. With ``frozen``, a changed list is an error."""
    reference = Reference.model_validate(json.loads(path.read_bytes()))
    if frozen is not None and digest(reference) != frozen:
        raise ValueError(f"{path.name} differs from the frozen reference list")
    return reference


# --- readable version

_GROUPS = (
    ("In scope", lambda c: c.decision == "in_scope"),
    ("Out of scope, but a first step can be observed", lambda c: c.decision == "out_of_scope" and c.first_step is not None),
    ("Out of scope", lambda c: c.decision == "out_of_scope" and c.first_step is None and c.counted),
    ("Disabled in this installation (not counted)", lambda c: not c.counted),
)


def _expectation(item: Expectation | None) -> str:
    if item is None:
        return ""
    if item.kind == "finding":
        found = f"finding `{item.check_id}`"
    elif item.kind == "js_observation":
        found = f"JavaScript observation, D20 rule ({item.rule})"
    else:
        found = f"{'client route' if item.kind == 'inventory' else 'answered request'}"
    return found + (" on " + ", ".join(f"`{p}`" for p in item.paths) if item.paths else "")


def _cell(text: str) -> str:
    return text.replace("|", "\\|") or "–"


def markdown(reference: Reference, sha256: str) -> str:
    lines = [
        "# Reference list for the accuracy measurement", "",
        f"**Status:** {reference.status}. The list is frozen: SHA-256 `{sha256}` of its canonical JSON",
        "(`reference.json`). Generated by `python -m ghostmap.accuracy.reference`; do not edit by hand.", "",
        f"Juice Shop {reference.juice_shop.version}, copied from the local container without network access:", "",
        *[f"- `{name}`: `{value}`" for name, value in reference.juice_shop.sha256.items()], "",
        "Method, reason codes and result types: [accuracy.md](../accuracy.md).", "",
    ]  # fmt: skip
    for title, test in _GROUPS:
        members = sorted((c for c in reference.challenges if test(c)), key=lambda c: (c.difficulty, c.key))
        lines += [f"## {title} ({len(members)})", "",
                  "| Key | Name | Difficulty | Reasons | Expected | First step | Note |", "|---|---|---|---|---|---|---|"]
        lines += [
            f"| `{c.key}` | {_cell(c.name)} | {c.difficulty} | {', '.join(f'`{r}`' for r in c.reasons) or '–'} "
            f"| {_cell(_expectation(c.full))} | {_cell(_expectation(c.first_step))} | {_cell(c.note)} |"
            for c in members
        ]
        lines.append("")
    return "\n".join(lines)


if __name__ == "__main__":
    loaded = load()
    print(markdown(loaded, digest(loaded)), end="")
