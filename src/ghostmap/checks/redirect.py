"""Redirect allowlist (D11, changed 2026-12-17): does the redirect endpoint send users to the destinations in the code?

Only requests whose ``to`` value is written in the code are ever sent; GhostMap never chooses a destination, and
the redirect is never followed. Whether a destination is still needed is a human judgement (T-IMP-45).
"""

from __future__ import annotations

from collections.abc import Collection, Iterator
from urllib.parse import parse_qsl, urlsplit

from ghostmap.checks.base import Fact, Note, Response, relevant
from ghostmap.redaction import mask_text

CHECK_IDS = ("redirect.allowlist",)
NOTHING_TO_CHECK = Note("check.redirect.no_response", "no redirect request with a destination from the code was answered")
CHECK_ID = CHECK_IDS[0]
ATTEMPTS = 2  # both passes; a third attempt is only made when they differ or one failed (D8)


def destination(request_target: str) -> str | None:
    """The external destination of ``/redirect?to=…``: an absolute http(s) address with a host; otherwise None."""
    parts = urlsplit(request_target)
    if not parts.path.endswith("/redirect"):
        return None
    values = [value for name, value in parse_qsl(parts.query, keep_blank_values=True) if name == "to"]
    if len(values) != 1:
        return None
    target = urlsplit(values[0])
    return values[0] if target.scheme in ("http", "https") and target.netloc else None


def check(responses: list[Response], failed: Collection[str] = ()) -> Iterator[tuple[Response, Fact]]:
    """``failed``: request targets with at least one failed attempt; their result is never trusted."""
    by_target: dict[str, list[Response]] = {}
    for response in relevant(responses):
        if destination(response.request_target) is not None:
            by_target.setdefault(response.request_target, []).append(response)
    for target, answers in by_target.items():
        fact = _judge(str(destination(target)), answers, target in failed)
        for response in answers:
            yield response, fact


def _accepted(response: Response, wanted: str) -> tuple[int, str | None]:
    """What matters in one answer: the status and whether Location is exactly the destination."""
    locations = response.values("location")
    exact = response.is_redirect and len(locations) == 1 and locations[0] in (wanted, mask_text(wanted))
    return response.status_code, ("exact" if exact else (locations[0] if len(locations) == 1 else None))


def _judge(wanted: str, answers: list[Response], failed: bool) -> Fact:
    params = (("destination", wanted),)
    if failed or len(answers) != ATTEMPTS:
        summary = "an attempt failed or was repeated; the result is not judged"
        return Fact(CHECK_ID, "inconclusive", "check.redirect.attempt_failed", summary, params=params)
    if len({_accepted(answer, wanted) for answer in answers}) > 1:
        summary = "the two attempts answered differently"
        return Fact(CHECK_ID, "inconclusive", "check.redirect.attempts_differ", summary, params=params)
    if _accepted(answers[0], wanted)[1] == "exact":
        summary = "the redirect endpoint sends users to a destination from the code"
        return Fact(CHECK_ID, "issue", "check.redirect.external_accepted", summary, params=params)
    return Fact(CHECK_ID, "pass", "check.redirect.refused", "the redirect endpoint did not send users there", params=params)
