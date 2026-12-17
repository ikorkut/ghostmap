"""Cookie attributes (D22). Only names and attributes are read; values are already masked."""

from __future__ import annotations

from collections.abc import Iterator
from email.utils import parsedate_to_datetime

from ghostmap.checks.base import Fact, Note, Response, relevant
from ghostmap.models import CheckOutcome

CHECK_IDS = ("cookies.httponly", "cookies.secure", "cookies.samesite", "cookies.domain")
NOTHING_TO_CHECK = Note(
    "check.cookies.none_set", "no cookie was set; requests are sent without a session, so session cookies cannot be seen"
)

HTTP_CONTEXT = Note("note.served_over_http", "the target is served over HTTP")
BROWSER_DEFAULT = Note("note.samesite_default", "the default differs between browsers")


def parse_cookie(value: str) -> tuple[str, dict[str, str]]:
    """Name and attributes of a ``Set-Cookie`` value. Of a repeated attribute the last one counts."""
    pair, *parts = value.split(";")
    name = pair.split("=", 1)[0].strip() if "=" in pair else ""
    attributes = {}
    for part in parts:
        key, _, content = part.partition("=")
        attributes[key.strip().lower()] = content.strip()
    return name, attributes


def check(responses: list[Response]) -> Iterator[tuple[Response, Fact]]:
    for response in relevant(responses):
        for value in response.values("set-cookie"):
            name, attributes = parse_cookie(value)
            if _is_deleted(attributes):
                continue
            for fact in _facts(name, attributes):
                yield response, fact


def _is_deleted(attributes: dict[str, str]) -> bool:
    """``Max-Age=0`` or ``Expires`` in 1970 removes a cookie; its attributes protect nothing."""
    try:
        if "max-age" in attributes:  # wins over Expires
            return int(attributes["max-age"]) <= 0
        return parsedate_to_datetime(attributes.get("expires", "")).year <= 1970
    except (ValueError, TypeError):
        return False


def _facts(name: str, attributes: dict[str, str]) -> Iterator[Fact]:
    def fact(attribute: str, outcome: CheckOutcome, key: str, text: str, *context: Note) -> Fact:
        summary = f"cookie '{name}' {text}"
        return Fact(f"cookies.{attribute}", outcome, f"check.cookies.{key}", summary, context, (("name", name),))

    if "httponly" in attributes:
        yield fact("httponly", "pass", "httponly_set", "has HttpOnly")
    else:
        yield fact("httponly", "issue", "httponly_missing", "can be read by scripts (no HttpOnly)")

    secure = "secure" in attributes
    if secure:
        yield fact("secure", "pass", "secure_set", "has Secure")
    else:
        yield fact("secure", "issue", "secure_missing", "is also sent over HTTP (no Secure)", HTTP_CONTEXT)

    same_site = attributes.get("samesite", "").lower()
    if same_site in ("lax", "strict"):
        yield fact("samesite", "pass", f"samesite_{same_site}", f"has SameSite={same_site}")
    elif same_site == "none" and secure:
        yield fact("samesite", "issue", "samesite_none", "is sent with cross-site requests (SameSite=None)")
    elif same_site == "none":
        text = "is sent with cross-site requests (SameSite=None) and has no Secure"
        yield fact("samesite", "issue", "samesite_none_insecure", text)
    else:
        yield fact("samesite", "issue", "samesite_missing", "has no valid SameSite", BROWSER_DEFAULT)

    if attributes.get("domain"):
        yield fact("domain", "issue", "domain_set", "is also sent to subdomains (Domain is set)")
    else:
        yield fact("domain", "pass", "domain_missing", "is sent only to this host")
