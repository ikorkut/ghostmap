"""Secret detection and masking (decision D10, CLAUDE.md rule 6).

Used by the extractor for constant query values and code snippets, by the prober for headers, and later by ``evidence.py``.

A constant value counts as a secret if it contains a JWT-like string, is 32+ hex characters, is
24+ characters with both letters and digits, or belongs to a parameter with a clearly secret name.
A value that starts with ``http://`` or ``https://`` is a URL and is not a secret as a whole.
E-mail-like values are masked too (CLAUDE.md rule 6: never store personal data).
"""

from __future__ import annotations

import re

SECRET_PARAMETER_NAMES = frozenset(
    {"token", "access_token", "secret", "password", "apikey", "api_key", "auth", "session", "sig"}
)

JWT_PATTERN = re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")
EMAIL_PATTERN = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
_HEX_32 = re.compile(r"[0-9a-fA-F]{32,}")
# 24+ characters from a token alphabet, with at least one letter and one digit.
_LETTER_DIGIT_24 = re.compile(r"(?=[A-Za-z0-9_-]*\d)(?=[A-Za-z0-9_-]*[A-Za-z])[A-Za-z0-9_-]{24,}")
_TOKEN_IN_TEXT = re.compile(r"(?<![A-Za-z0-9_-])(?:[0-9a-fA-F]{32,}|" + _LETTER_DIGIT_24.pattern + r")(?![A-Za-z0-9_-])")
_URL_IN_TEXT = re.compile(r"https?://[^\s`'\"<>]+")
_SECRET_PARAMETER_IN_TEXT = re.compile(
    r"(?i)\b(" + "|".join(sorted(SECRET_PARAMETER_NAMES, key=len, reverse=True)) + r")=([^&\s`'\"]+)"
)

MASK = "<redacted>"
EMAIL_MASK = "<email>"
JWT_MASK = "<jwt>"


def is_url(value: str) -> bool:
    return value.lower().startswith(("http://", "https://"))


def looks_like_secret(value: str, name: str | None = None) -> bool:
    """Should this constant value (optionally of parameter ``name``) be masked?"""
    if is_url(value):
        return False
    if name is not None and name.lower() in SECRET_PARAMETER_NAMES:
        return True
    return bool(
        JWT_PATTERN.search(value)
        or EMAIL_PATTERN.search(value)
        or _HEX_32.fullmatch(value)
        or _LETTER_DIGIT_24.fullmatch(value)
    )


def mask_text(text: str) -> str:
    """Mask JWTs, e-mail addresses, secret parameter values and token-like strings in ``text``.

    Token-like strings inside an ``http(s)://`` URL are left alone (D10 URL exception);
    JWTs, e-mail addresses and secret parameter values are masked everywhere.
    """
    text = JWT_PATTERN.sub(JWT_MASK, text)
    text = EMAIL_PATTERN.sub(EMAIL_MASK, text)
    text = _SECRET_PARAMETER_IN_TEXT.sub(lambda match: f"{match.group(1)}={MASK}", text)

    pieces: list[str] = []
    last = 0
    for url in _URL_IN_TEXT.finditer(text):
        pieces.append(_TOKEN_IN_TEXT.sub(MASK, text[last : url.start()]))
        pieces.append(url.group(0))
        last = url.end()
    pieces.append(_TOKEN_IN_TEXT.sub(MASK, text[last:]))
    return "".join(pieces)


# --- response headers --------------------------------------------------------------------------

_SECRET_HEADER_NAME = re.compile(r"(?i)authorization|^cookie$|token|secret|api-?key")


def mask_headers(headers: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """Mask header values. Cookie names and attributes stay visible, cookie values never do."""
    return [(name, _mask_header(name, value)) for name, value in headers]


def _mask_header(name: str, value: str) -> str:
    if name.lower() == "set-cookie":
        pair, separator, attributes = value.partition(";")
        cookie_name, equals, _ = pair.partition("=")
        masked = f"{mask_text(cookie_name)}={MASK}" if equals else MASK
        return masked + separator + mask_text(attributes)
    if _SECRET_HEADER_NAME.search(name):
        return MASK
    return mask_text(value)
