"""Shape labels (D32): a rough form of a sensitive value, chosen in memory and stored instead of the value.

This is a deliberate, limited exception to "values and lengths are not stored": the label comes from a fixed list, and
neither the value, nor its length, nor any part of it is kept. It is used only for fields whose name looks sensitive.
"""

from __future__ import annotations

import re
from typing import Any, Literal, get_args

ShapeLabel = Literal[
    "email", "hex_hash_md5_like", "hex_hash_sha1_like", "hex_hash_sha256_like", "bcrypt_like", "jwt", "uuid", "url",
    "number", "other",
]  # fmt: skip
SHAPE_LABELS: tuple[ShapeLabel, ...] = get_args(ShapeLabel)

# Order matters: the first match wins.
_PATTERNS: tuple[tuple[ShapeLabel, re.Pattern[str]], ...] = (
    ("jwt", re.compile(r"eyJ[\w-]+\.eyJ[\w-]*\.[\w-]*")),
    ("bcrypt_like", re.compile(r"\$2[aby]?\$\d{2}\$[./A-Za-z0-9]{53}")),
    ("uuid", re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")),
    ("email", re.compile(r"[^@\s]+@[^@\s]+\.[A-Za-z]{2,}")),
    ("url", re.compile(r"https?://\S+")),
    ("hex_hash_md5_like", re.compile(r"[0-9a-fA-F]{32}")),
    ("hex_hash_sha1_like", re.compile(r"[0-9a-fA-F]{40}")),
    ("hex_hash_sha256_like", re.compile(r"[0-9a-fA-F]{64}")),
    ("number", re.compile(r"-?\d+(?:\.\d+)?")),
)


def shape_label(value: Any) -> ShapeLabel | None:
    """The label of one filled value, or None for values that have no shape (empty, true/false, objects, lists)."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int | float):
        return "number"
    if not isinstance(value, str) or not value:
        return None
    return next((label for label, pattern in _PATTERNS if pattern.fullmatch(value)), "other")
