"""Cookie attributes (D22). Only names and attributes are read; values are already masked."""

from __future__ import annotations

from collections.abc import Iterator
from email.utils import parsedate_to_datetime

from ghostmap.checks.base import Fact, Response, relevant

CHECK_IDS = ("cookies.httponly", "cookies.secure", "cookies.samesite", "cookies.domain")
NOTHING_TO_CHECK = "no cookie was set; requests are sent without a session, so session cookies cannot be seen"

HTTP_CONTEXT = "the target is served over HTTP"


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
            for fact in _facts(f"cookie '{name}'", attributes):
                yield response, fact


def _is_deleted(attributes: dict[str, str]) -> bool:
    """``Max-Age=0`` or ``Expires`` in 1970 removes a cookie; its attributes protect nothing."""
    try:
        if "max-age" in attributes:  # wins over Expires
            return int(attributes["max-age"]) <= 0
        return parsedate_to_datetime(attributes.get("expires", "")).year <= 1970
    except (ValueError, TypeError):
        return False


def _facts(cookie: str, attributes: dict[str, str]) -> Iterator[Fact]:
    if "httponly" in attributes:
        yield Fact("cookies.httponly", "pass", f"{cookie} has HttpOnly")
    else:
        yield Fact("cookies.httponly", "issue", f"{cookie} can be read by scripts (no HttpOnly)")

    secure = "secure" in attributes
    if secure:
        yield Fact("cookies.secure", "pass", f"{cookie} has Secure")
    else:
        yield Fact("cookies.secure", "issue", f"{cookie} is also sent over HTTP (no Secure)", (HTTP_CONTEXT,))

    same_site = attributes.get("samesite", "").lower()
    if same_site in ("lax", "strict"):
        yield Fact("cookies.samesite", "pass", f"{cookie} has SameSite={same_site}")
    elif same_site == "none":
        problem = "is sent with cross-site requests (SameSite=None)" + ("" if secure else " and has no Secure")
        yield Fact("cookies.samesite", "issue", f"{cookie} {problem}")
    else:
        yield Fact("cookies.samesite", "issue", f"{cookie} has no valid SameSite", ("the default differs between browsers",))

    if attributes.get("domain"):
        yield Fact("cookies.domain", "issue", f"{cookie} is also sent to subdomains (Domain is set)")
    else:
        yield Fact("cookies.domain", "pass", f"{cookie} is sent only to this host")
