"""Which JSON field names look sensitive (D22). Shared by the disclosure check and the JSON shape (D32)."""

from __future__ import annotations

import re

# The only list of sensitive JSON fields (D22). Compared with the last word or the last two words of a field name.
# Very general words such as "key" are left out on purpose.
SENSITIVE_FIELDS = frozenset(
    {
        "password", "password hash", "hash", "salt", "secret", "totp secret", "token", "deluxe token", "jwt", "session",
        "api key", "private key", "mnemonic", "seed", "card num", "cvv", "email", "login ip", "security answer",
        "lastloginip",  # written without any word boundary
        "passwd", "pwd",  # common spellings of password (İdil, 2026-12-17)
    }
)  # fmt: skip
# Full names that match the list but are meant to be public.
PUBLIC_FIELDS = frozenset({"privacy contact email"})

# "APIKey" -> API, Key; digits and separators are skipped.
_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")
_SENSITIVE_JOINED = frozenset(entry.replace(" ", "") for entry in SENSITIVE_FIELDS)


def last_part(name: str) -> str:
    """``data[].User.password`` -> ``password``"""
    return name.rsplit(".", 1)[-1].removesuffix("[]")


def words_of(name: str) -> list[str]:
    """Split camelCase and snake_case: ``deluxeToken`` -> ``deluxe``, ``token``"""
    return [word.lower() for word in _WORD.findall(name)]


def is_sensitive(field_name: str) -> bool:
    """Compare without spaces, so that ``apiKey``, ``api_key`` and ``apikey`` are the same."""
    words = words_of(last_part(field_name))
    if " ".join(words) in PUBLIC_FIELDS:
        return False
    return "".join(words[-1:]) in _SENSITIVE_JOINED or "".join(words[-2:]) in _SENSITIVE_JOINED


__all__ = ["PUBLIC_FIELDS", "SENSITIVE_FIELDS", "is_sensitive", "last_part", "words_of"]
