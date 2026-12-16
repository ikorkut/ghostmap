"""Shared parts of the checks: the response they read and the grouping of equal observations."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from html.parser import HTMLParser

from ghostmap.fingerprint import media_type
from ghostmap.models import CheckOutcome, CheckResult


@dataclass(frozen=True)
class Response:
    """One received response. Header values are masked; ``body`` exists only in memory during a scan."""

    request_target: str
    evidence_id: str
    status_code: int
    headers: list[tuple[str, str]]
    is_default: bool = False  # matches the server's answer to unknown paths (D7)
    body: bytes | None = field(default=None, repr=False)

    def values(self, name: str) -> list[str]:
        return [value for key, value in self.headers if key.lower() == name]

    @property
    def is_html(self) -> bool:
        return media_type(next(iter(self.values("content-type")), None)) == "text/html"

    @property
    def is_redirect(self) -> bool:
        return self.status_code in (301, 302, 303, 307, 308)


@dataclass(frozen=True)
class Fact:
    """What one check saw in one response. ``summary`` must not contain values from the response."""

    check_id: str
    outcome: CheckOutcome
    summary: str
    context: tuple[str, ...] = ()


def group(check_ids: tuple[str, ...], facts: Iterable[tuple[Response, Fact]], nothing: str) -> list[CheckResult]:
    """Join equal facts to one result. A check without any fact is ``inconclusive``, never silent."""
    found: dict[Fact, list[Response]] = {}
    for response, fact in facts:
        found.setdefault(fact, []).append(response)
    results = []
    for check_id in check_ids:
        own = [(fact, responses) for fact, responses in found.items() if fact.check_id == check_id]
        if not own:
            results.append(CheckResult(check_id=check_id, outcome="inconclusive", summary=nothing))
        for fact, responses in own:
            results.append(
                CheckResult(
                    check_id=check_id,
                    outcome=fact.outcome,
                    summary=fact.summary,
                    context=list(fact.context),
                    affected=list(dict.fromkeys(response.request_target for response in responses)),
                    evidence_ids=list(dict.fromkeys(response.evidence_id for response in responses)),
                )
            )
    return results


class _MetaParser(HTMLParser):
    def __init__(self, attribute: str, name: str) -> None:
        super().__init__()
        self.attribute, self.name = attribute, name
        self.contents: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        if tag == "meta" and (values.get(self.attribute) or "").strip().lower() == self.name:
            self.contents.append(values.get("content") or "")


def meta_contents(response: Response, attribute: str, name: str) -> list[str]:
    """``content`` of matching ``<meta>`` tags, for example ``http-equiv="content-security-policy"``."""
    if response.body is None or not response.is_html:
        return []
    parser = _MetaParser(attribute, name)
    parser.feed(response.body.decode("utf-8", errors="replace"))
    return parser.contents
