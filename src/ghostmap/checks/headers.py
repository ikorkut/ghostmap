"""Simple security headers (D22)."""

from __future__ import annotations

from collections.abc import Iterator

from ghostmap.checks.base import Fact, Note, Response, meta_contents, relevant
from ghostmap.checks.csp import enforced_policies, is_broad

CHECK_IDS = (
    "headers.nosniff",
    "headers.frame_protection",
    "headers.referrer_policy",
    "headers.permissions_policy",
    "headers.hsts",
)
NOTHING_TO_CHECK = Note("check.headers.no_response", "no suitable response was received")

REFERRER_DEFAULT = Note(
    "note.referrer_default", "without this header, current browsers use strict-origin-when-cross-origin"
)
_WEAK_REFERRER = frozenset({"unsafe-url", "no-referrer-when-downgrade"})
_GOOD_REFERRER = frozenset(
    {"no-referrer", "origin", "origin-when-cross-origin", "same-origin", "strict-origin", "strict-origin-when-cross-origin"}
)


def check(responses: list[Response]) -> Iterator[tuple[Response, Fact]]:
    for response in relevant(responses):
        if not response.is_redirect:  # browsers do not show the content of a redirect
            yield response, _nosniff(response)
            if response.is_html:
                yield response, _frame_protection(response)
                yield response, _referrer_policy(response)
                yield response, _permissions_policy(response)
        # The scope allows only http:// targets.
        yield response, Fact("headers.hsts", "not_applicable", "check.headers.hsts_over_http", "browsers ignore this header over HTTP")


def _tokens(response: Response, name: str) -> list[str]:
    return [token.strip().lower() for token in ",".join(response.values(name)).split(",") if token.strip()]


def _nosniff(response: Response) -> Fact:
    tokens = _tokens(response, "x-content-type-options")
    if tokens[:1] == ["nosniff"]:
        return Fact("headers.nosniff", "pass", "check.headers.nosniff_set", "X-Content-Type-Options is nosniff")
    if tokens:
        summary = "X-Content-Type-Options has no valid value"
        return Fact("headers.nosniff", "issue", "check.headers.nosniff_invalid", summary)
    return Fact("headers.nosniff", "issue", "check.headers.nosniff_missing", "no X-Content-Type-Options")


def _frame_protection(response: Response) -> Fact:
    check_id = "headers.frame_protection"
    ancestors = [policy["frame-ancestors"] for policy in enforced_policies(response) if "frame-ancestors" in policy]
    if ancestors:  # browsers then ignore X-Frame-Options
        if all(is_broad(sources) for sources in ancestors):
            return Fact(check_id, "issue", "check.headers.frame_ancestors_broad", "frame-ancestors allows any site")
        return Fact(check_id, "pass", "check.headers.frame_ancestors_set", "framing is restricted by frame-ancestors")
    tokens = _tokens(response, "x-frame-options")
    if tokens and set(tokens) <= {"deny", "sameorigin"}:
        return Fact(check_id, "pass", "check.headers.x_frame_options_set", "framing is restricted by X-Frame-Options")
    if tokens:
        return Fact(check_id, "issue", "check.headers.x_frame_options_invalid", "X-Frame-Options has no valid value")
    return Fact(check_id, "issue", "check.headers.frame_missing", "framing is not restricted")


def _referrer_policy(response: Response) -> Fact:
    check_id = "headers.referrer_policy"
    tokens = _tokens(response, "referrer-policy")
    tokens += [content.strip().lower() for content in meta_contents(response, "name", "referrer")]
    known = [token for token in tokens if token in _WEAK_REFERRER | _GOOD_REFERRER]
    if not known:
        return Fact(check_id, "issue", "check.headers.referrer_missing", "no valid Referrer-Policy", (REFERRER_DEFAULT,))
    if known[-1] in _WEAK_REFERRER:  # the last known value counts
        summary = "Referrer-Policy sends the full address to other sites"
        return Fact(check_id, "issue", "check.headers.referrer_unsafe", summary)
    return Fact(check_id, "pass", "check.headers.referrer_set", "Referrer-Policy limits the address sent to other sites")


def _permissions_policy(response: Response) -> Fact:
    if response.values("permissions-policy"):
        return Fact("headers.permissions_policy", "pass", "check.headers.permissions_set", "a Permissions-Policy is sent")
    return Fact("headers.permissions_policy", "issue", "check.headers.permissions_missing", "no Permissions-Policy")
