"""Cross-origin access, as far as it is visible without sending an ``Origin`` header (D22)."""

from __future__ import annotations

from collections.abc import Iterator

from ghostmap.checks.base import Fact, Response, relevant

CHECK_IDS = ("cors.allow_origin",)
NOTHING_TO_CHECK = "no response was received"

LIMITATION = "GhostMap sends no Origin header, so it was not tested whether the server reflects the origin"
WILDCARD_CONTEXT = (
    "Access-Control-Allow-Origin: * without credentials – browsers do not send cookies to such endpoints cross-origin"
)
REJECTED_CONTEXT = "browsers reject the combination of * and credentials for requests with cookies"


def check(responses: list[Response]) -> Iterator[tuple[Response, Fact]]:
    for response in relevant(responses):
        yield response, _allow_origin(response)


def _allow_origin(response: Response) -> Fact:
    check_id = "cors.allow_origin"
    origins = [value.strip().lower() for value in response.values("access-control-allow-origin")]
    credentials = "true" in [value.strip().lower() for value in response.values("access-control-allow-credentials")]
    if not origins:
        return Fact(check_id, "inconclusive", "no Access-Control-Allow-Origin without an Origin header", (LIMITATION,))
    if len(origins) > 1:
        return Fact(check_id, "issue", "several Access-Control-Allow-Origin headers; browsers reject this", (LIMITATION,))
    if origins[0] == "*":
        if credentials:
            return Fact(check_id, "issue", "any origin is allowed, together with credentials", (REJECTED_CONTEXT, LIMITATION))
        return Fact(check_id, "issue", "any origin may read the response", (WILDCARD_CONTEXT, LIMITATION))
    if origins[0] == "null":
        together = ", together with credentials" if credentials else ""
        return Fact(check_id, "issue", f"the origin 'null' is allowed{together}; sandboxed pages can use it", (LIMITATION,))
    summary = "one specific origin is allowed" + (", with credentials" if credentials else "")
    return Fact(check_id, "inconclusive", summary, (LIMITATION,))
