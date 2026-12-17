"""Shared parts of the checks: the response they read and the grouping of equal observations."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from html.parser import HTMLParser
from typing import Any, Literal

from ghostmap.fingerprint import media_type
from ghostmap.models import MATCHING_LEVELS, CheckOutcome, CheckResult, Message

Role = Literal["page", "canary", "source_map"]


@dataclass(frozen=True)
class Response:
    """One received response. Header values are masked; ``body`` exists only in memory during a scan."""

    request_target: str
    evidence_id: str
    status_code: int
    headers: list[tuple[str, str]]
    is_default: bool = False  # matches the server's answer to unknown paths (D7)
    body: bytes | None = field(default=None, repr=False)
    role: Role = "page"
    json_fields: dict[str, bool | None] | None = None  # field name -> empty; None if it was not recorded
    json_shapes: dict[str, tuple[str, ...]] = field(default_factory=dict)  # D32: labels of sensitive filled fields
    fields_complete: bool = True
    note: Note | None = None  # a limitation of this response, shown in every result that uses it

    def values(self, name: str) -> list[str]:
        return [value for key, value in self.headers if key.lower() == name]

    @property
    def is_html(self) -> bool:
        return media_type(next(iter(self.values("content-type")), None)) == "text/html"

    @property
    def is_redirect(self) -> bool:
        return self.status_code in (301, 302, 303, 307, 308)


def relevant(responses: list[Response]) -> list[Response]:
    """Without canaries and without paths that only return the server's default response (D7, D22)."""
    return [response for response in responses if response.role != "canary" and not response.is_default]


def attempt_response(evidence_id: str, payload: dict[str, Any], body: bytes | None = None) -> Response | None:
    """The response of a stored ``attempt`` record; None if the request failed."""
    if payload["status_code"] is None:
        return None
    role: Role = "page"
    if payload["role"] == "source_map":
        role = "source_map"
    elif payload["role"].endswith("_canary"):
        role = "canary"
    shape = (payload["fingerprint"] or {}).get("json_shape")
    fields: dict[str, bool | None] | None = None
    shapes: dict[str, tuple[str, ...]] = {}
    if shape is not None:
        fields = {}
        for item in shape["fields"]:
            if isinstance(item, str):  # older evidence has only the names
                fields[item] = None
            else:
                fields[item["name"]] = item["empty"]
                if item.get("shapes") is not None:  # D32; older evidence has none
                    shapes[item["name"]] = tuple(item["shapes"])
    return Response(
        request_target=payload["request_target"],
        evidence_id=evidence_id,
        status_code=payload["status_code"],
        headers=[(name, value) for name, value in payload["headers"]],
        is_default=(payload["baseline"] or {}).get("level") in MATCHING_LEVELS,
        body=body,
        role=role,
        json_fields=fields,
        json_shapes=shapes,
        fields_complete=shape is None or not shape["fields_truncated"],
    )


# Parameters of a message: hashable, so that equal facts can be joined.
Params = tuple[tuple[str, int | str | tuple[str, ...]], ...]


@dataclass(frozen=True)
class Note:
    """A fact that helps to judge the result: message key, English text for the evidence, parameters."""

    key: str
    text: str
    params: Params = ()


@dataclass(frozen=True)
class Fact:
    """What one check saw in one response. ``summary`` must not contain values from the response.

    ``key`` names the result for the trust engine and for the translations; ``summary`` is only for people.
    """

    check_id: str
    outcome: CheckOutcome
    key: str
    summary: str
    context: tuple[Note, ...] = ()
    params: Params = ()


def _message(key: str, params: Params) -> Message:
    return Message(key=key, params={name: list(v) if isinstance(v, tuple) else v for name, v in params})


def group(check_ids: tuple[str, ...], facts: Iterable[tuple[Response, Fact]], nothing: Note) -> list[CheckResult]:
    """Join equal facts to one result. A check without any fact is ``inconclusive``, never silent."""
    found: dict[Fact, list[Response]] = {}
    for response, fact in facts:
        found.setdefault(fact, []).append(response)
    results = []
    for check_id in check_ids:
        own = [(fact, responses) for fact, responses in found.items() if fact.check_id == check_id]
        if not own:
            results.append(
                CheckResult(check_id=check_id, outcome="inconclusive", summary=nothing.text, message=_message(nothing.key, ()))
            )
        for fact, responses in own:
            notes = [*fact.context, *_notes(responses)]
            results.append(
                CheckResult(
                    check_id=check_id,
                    outcome=fact.outcome,
                    summary=fact.summary,
                    context=[note.text for note in notes],
                    message=_message(fact.key, fact.params),
                    notes=[_message(note.key, note.params) for note in notes],
                    affected=list(dict.fromkeys(response.request_target for response in responses)),
                    evidence_ids=list(dict.fromkeys(response.evidence_id for response in responses)),
                )
            )
    return results


def _notes(responses: list[Response]) -> list[Note]:
    """Notes about one response name its path."""
    found = [
        replace(r.note, text=f"{r.request_target}: {r.note.text}", params=(("path", r.request_target),))
        for r in responses
        if r.note
    ]
    return list(dict.fromkeys(found))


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
