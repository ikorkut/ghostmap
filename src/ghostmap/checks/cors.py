"""Cross-origin access, as far as it is visible without sending an ``Origin`` header (D22)."""

from __future__ import annotations

from collections.abc import Iterator

from ghostmap.checks.base import Fact, Note, Response, relevant
from ghostmap.models import CheckOutcome

CHECK_IDS = ("cors.allow_origin",)
NOTHING_TO_CHECK = Note("check.cors.no_response", "no response was received")

LIMITATION = Note(
    "note.no_origin_sent", "GhostMap sends no Origin header, so it was not tested whether the server reflects the origin"
)
WILDCARD_CONTEXT = Note(
    "note.wildcard_without_credentials",
    "Access-Control-Allow-Origin: * without credentials – browsers do not send cookies to such endpoints cross-origin",
)
REJECTED_CONTEXT = Note(
    "note.wildcard_with_credentials", "browsers reject the combination of * and credentials for requests with cookies"
)


def check(responses: list[Response]) -> Iterator[tuple[Response, Fact]]:
    for response in relevant(responses):
        yield response, _allow_origin(response)


def _allow_origin(response: Response) -> Fact:
    check_id = "cors.allow_origin"
    origins = [value.strip().lower() for value in response.values("access-control-allow-origin")]
    credentials = "true" in [value.strip().lower() for value in response.values("access-control-allow-credentials")]

    def fact(outcome: CheckOutcome, key: str, summary: str, *context: Note) -> Fact:
        return Fact(check_id, outcome, f"check.cors.{key}", summary, (*context, LIMITATION))

    if not origins:
        return fact("inconclusive", "no_header", "no Access-Control-Allow-Origin without an Origin header")
    if len(origins) > 1:
        return fact("issue", "several_origins", "several Access-Control-Allow-Origin headers; browsers reject this")
    if origins[0] == "*":
        if credentials:
            summary = "any origin is allowed, together with credentials"
            return fact("issue", "any_origin_credentials", summary, REJECTED_CONTEXT)
        return fact("issue", "any_origin", "any origin may read the response", WILDCARD_CONTEXT)
    if origins[0] == "null":
        if credentials:
            summary = "the origin 'null' is allowed, together with credentials; sandboxed pages can use it"
            return fact("issue", "null_credentials", summary)
        return fact("issue", "null", "the origin 'null' is allowed; sandboxed pages can use it")
    if credentials:
        return fact("inconclusive", "one_origin_credentials", "one specific origin is allowed, with credentials")
    return fact("inconclusive", "one_origin", "one specific origin is allowed")
