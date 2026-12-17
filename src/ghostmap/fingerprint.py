"""Response fingerprints and their comparison, for soft-404 detection (D7).

A server can answer unknown paths with status 200 (a "soft 404"). GhostMap therefore compares every
response with canary responses: answers to random paths that cannot exist.

Default responses may contain changing text. Before hashing, only these parts are replaced by fixed
placeholders: the requested path, ISO timestamps and UUIDs. Other numbers are kept on purpose,
otherwise responses with different data would look the same.
"""

from __future__ import annotations

import hashlib
import html
import json
import re
from typing import Any

from ghostmap.fieldnames import is_sensitive
from ghostmap.http import HttpResult
from ghostmap.models import BaselineMatch, Fingerprint, JsonField, JsonShape, JsonType, MatchLevel
from ghostmap.redaction import mask_text
from ghostmap.shapes import ShapeLabel, shape_label

SIMILAR_SIZE_TOLERANCE = 0.05  # D7: not validated, no similar response occurred in the first live run
MAX_JSON_FIELDS = 200
MAX_JSON_DEPTH = 4
MAX_TITLE_LENGTH = 200

_ISO_TIME = re.compile(rb"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?")
_UUID = re.compile(rb"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")
_TITLE = re.compile(rb"(?is)<title[^>]*>(.*?)</title>")

LEVEL_ORDER: dict[MatchLevel, int] = {"different": 0, "similar": 1, "normalized": 2, "exact": 3}


def media_type(content_type: str | None) -> str:
    return (content_type or "").split(";", 1)[0].strip().lower()


def normalize_body(body: bytes, request_target: str) -> bytes:
    """Replace the parts that are expected to change. Works on bytes, so no information is lost."""
    path = request_target.split("?", 1)[0]
    for text in (request_target, html.escape(request_target), path):
        if text != "/":  # replacing "/" would change every URL and closing tag
            body = body.replace(text.encode(), b"<path>")
    body = _ISO_TIME.sub(b"<time>", body)
    return _UUID.sub(b"<uuid>", body)


def fingerprint(status_code: int, content_type: str | None, body: bytes, request_target: str) -> Fingerprint:
    kind = media_type(content_type)
    normalized = normalize_body(body, request_target)
    return Fingerprint(
        status_code=status_code,
        media_type=kind,
        size=len(body),
        sha256=hashlib.sha256(body).hexdigest(),
        normalized_sha256=hashlib.sha256(normalized).hexdigest(),
        title=_title(normalized) if kind == "text/html" else None,
        json_shape=_json_shape(body) if kind == "application/json" or kind.endswith("+json") else None,
    )


def fingerprint_of(result: HttpResult, request_target: str) -> Fingerprint:
    return fingerprint(result.status_code, result.header("content-type"), result.body, request_target)


def compare(one: Fingerprint, other: Fingerprint) -> MatchLevel:
    """How close are two responses? Only ``exact`` and ``normalized`` count as a match."""
    if (one.status_code, one.media_type) != (other.status_code, other.media_type):
        return "different"
    if one.sha256 == other.sha256:
        return "exact"
    if one.normalized_sha256 == other.normalized_sha256:
        return "normalized"
    if _same_structure(one, other) and _similar_size(one.size, other.size):
        return "similar"
    return "different"


def closest(response: Fingerprint, references: list[tuple[str, Fingerprint]]) -> BaselineMatch | None:
    """The best match among labelled references; the first one wins a tie."""
    best: BaselineMatch | None = None
    for label, reference in references:
        level = compare(response, reference)
        if best is None or LEVEL_ORDER[level] > LEVEL_ORDER[best.level]:
            best = BaselineMatch(level=level, reference=None if level == "different" else label)
    return best


def _same_structure(one: Fingerprint, other: Fingerprint) -> bool:
    if one.title and one.title == other.title:
        return True
    if one.json_shape is None or other.json_shape is None:
        return False
    names = [field.name for field in one.json_shape.fields]
    return bool(names) and names == [field.name for field in other.json_shape.fields]


def _similar_size(one: int, other: int) -> bool:
    return abs(one - other) <= SIMILAR_SIZE_TOLERANCE * max(one, other)


def _title(body: bytes) -> str | None:
    match = _TITLE.search(body)
    if match is None:
        return None
    text = " ".join(match.group(1).decode("utf-8", errors="replace").split())
    return mask_text(text)[:MAX_TITLE_LENGTH]


def _json_shape(body: bytes) -> JsonShape | None:
    try:
        data = json.loads(body)
        fields: dict[str, tuple[set[JsonType], bool, set[ShapeLabel]]] = {}
        too_deep = _collect_fields(data, "", 1, fields)
    except (ValueError, RecursionError):
        return None
    names = sorted(fields)
    return JsonShape(
        fields=[
            JsonField(name=name, types=sorted(fields[name][0]), empty=fields[name][1], shapes=_shapes(name, fields[name]))
            for name in names[:MAX_JSON_FIELDS]
        ],
        fields_truncated=too_deep or len(names) > MAX_JSON_FIELDS,
        record_count=_record_count(data),
    )


def _json_type(value: Any) -> JsonType:
    if value is None:
        return "null"
    if isinstance(value, bool):  # before numbers: bool is an int in Python
        return "boolean"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    return "object" if isinstance(value, dict) else "number"


def _is_empty(value: Any) -> bool:
    return value is None or value in ("", [], {})


def _shapes(name: str, field: tuple[set[JsonType], bool, set[ShapeLabel]]) -> list[ShapeLabel] | None:
    """Labels only for a filled field with a sensitive name (D32); otherwise not recorded."""
    if field[1] or not is_sensitive(name):
        return None
    return sorted(field[2])


def _collect_fields(
    value: Any, prefix: str, depth: int, fields: dict[str, tuple[set[JsonType], bool, set[ShapeLabel]]]
) -> bool:
    """Fields as paths, for example ``data[].id``. Names are masked; of a value only type and emptiness are kept,
    and for a sensitive name a shape label from a fixed list (D32). The value itself is never kept.

    Returns True if fields were left out because they are too deep.
    """
    if depth > MAX_JSON_DEPTH:
        return _has_fields(value)
    too_deep = False
    if isinstance(value, list):
        for item in value:
            too_deep |= _collect_fields(item, prefix + "[]", depth, fields)
    elif isinstance(value, dict):
        for key, item in value.items():
            name = f"{prefix}.{mask_text(key)}" if prefix else mask_text(key)
            types, empty, labels = fields.get(name, (set(), True, set()))
            label = shape_label(item) if not _is_empty(item) and is_sensitive(name) else None
            fields[name] = (types | {_json_type(item)}, empty and _is_empty(item), labels | ({label} if label else set()))
            too_deep |= _collect_fields(item, name, depth + 1, fields)
    return too_deep


def _has_fields(value: Any) -> bool:
    if isinstance(value, list):
        return any(_has_fields(item) for item in value)
    return isinstance(value, dict) and bool(value)


def _record_count(data: Any) -> int | None:
    """Length of the list, or of the only list directly inside the object (``{"data": [...]}``)."""
    if isinstance(data, list):
        return len(data)
    if isinstance(data, dict):
        lists = [value for value in data.values() if isinstance(value, list)]
        if len(lists) == 1:
            return len(lists[0])
    return None
