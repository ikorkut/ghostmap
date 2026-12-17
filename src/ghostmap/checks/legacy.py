"""Message keys for check results from before D24. That evidence has only English sentences.

The table covers exactly the sentences of ``trial-2`` (2026-12-16). It must not grow: newer evidence contains the keys.
An unknown sentence is an error and is never guessed.
"""

from __future__ import annotations

from ghostmap.models import CheckResult, Message

_SUMMARIES = {
    "no cookie was set; requests are sent without a session, so session cookies cannot be seen": "check.cookies.none_set",
    "any origin may read the response": "check.cors.any_origin",
    "there is no policy to examine": "check.csp.no_policy",
    "no Content-Security-Policy": "check.csp.missing",
    "a response with sensitive fields has neither no-store nor private with no-cache": "check.disclosure.cache_unprotected",
    "judged only for responses with sensitive fields": "check.disclosure.cache_not_needed",
    "challenge answer disclosed with the challenge": "check.disclosure.challenge_answer",
    "the challenge was not returned as JSON": "check.disclosure.challenge_not_json",
    "error response names a framework and its version": "check.disclosure.framework_version",
    "no known framework version in the error response": "check.disclosure.no_framework_version",
    "no field with a sensitive name": "check.disclosure.no_sensitive_fields",
    "the response has fields with sensitive names": "check.disclosure.sensitive_fields",
    "no Server or X-Powered-By header": "check.disclosure.no_server_header",
    "the address gives only the server's default response; there is no source map": "check.disclosure.source_map_default",
    "no known stack trace format in the error response": "check.disclosure.no_stack_trace",
    "no top-level version field": "check.disclosure.no_version_field",
    "the response has a top-level version field": "check.disclosure.version_field",
    "framing is restricted by X-Frame-Options": "check.headers.x_frame_options_set",
    "browsers ignore this header over HTTP": "check.headers.hsts_over_http",
    "X-Content-Type-Options is nosniff": "check.headers.nosniff_set",
    "a Permissions-Policy is sent": "check.headers.permissions_set",
    "no valid Referrer-Policy": "check.headers.referrer_missing",
}
_NOTES = {
    "Access-Control-Allow-Origin: * without credentials – browsers do not send cookies to such endpoints cross-origin": (
        "note.wildcard_without_credentials"
    ),
    "GhostMap sends no Origin header, so it was not tested whether the server reflects the origin": "note.no_origin_sent",
    "values are not stored: a filled field may also hold a masked or sample value": "note.values_not_stored",
    "without this header, current browsers use strict-origin-when-cross-origin": "note.referrer_default",
}
_FIELD_NOTES = {"filled": "note.fields_filled", "empty in every record": "note.fields_empty"}
_JAVASCRIPT_TRACE = "error response contains a stack trace (JavaScript)"


def with_message(result: CheckResult) -> CheckResult:
    """The result itself if it has a key, otherwise a copy with the key that belongs to its sentences."""
    if result.message is not None:
        return result
    return result.model_copy(update={"message": _summary(result.summary), "notes": [_note(c) for c in result.context]})


def _summary(text: str) -> Message:
    if text == _JAVASCRIPT_TRACE:
        return Message(key="check.disclosure.stack_trace", params={"kinds": ["JavaScript"]})
    if text not in _SUMMARIES:
        raise ValueError("the evidence has a check result without a key and with an unknown text")
    return Message(key=_SUMMARIES[text])


def _note(text: str) -> Message:
    label, _, fields = text.partition(": ")
    if label in _FIELD_NOTES and fields:
        return Message(key=_FIELD_NOTES[label], params={"fields": fields.split(", ")})
    if text not in _NOTES:
        raise ValueError("the evidence has a note without a key and with an unknown text")
    return Message(key=_NOTES[text])
