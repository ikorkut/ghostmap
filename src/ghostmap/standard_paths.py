"""Standard paths that are not in the JavaScript (D36), and the paths named in robots.txt.

The list is fixed here and grows only with İdil's approval: a test compares it with section 7 of
``docs/rules-of-engagement.md``. Each path is requested only if it is also in ``standard_requests`` of the approved
list. Paths named in robots.txt go into the inventory only and are never requested.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from ghostmap.extractor import query_params
from ghostmap.models import Candidate, ExtractionResult, SourceRef
from ghostmap.redaction import mask_text

STANDARD_PATTERN = "S_standard_path"
ROBOTS_PATTERN = "R_robots_txt"
ROBOTS_PATH = "/robots.txt"
ROBOTS_BLOCK = "robots_txt_inventory_only"
MAX_ROBOTS_BYTES = 64 * 1024  # RFC 9309, 2.5: crawlers must read at least 500 KiB; we only need the first rules
MAX_ROBOTS_PATHS = 200


@dataclass(frozen=True)
class StandardPath:
    path: str
    document: str  # where the path is defined
    reason: str


STANDARD_PATHS = (
    StandardPath(
        "/.well-known/security.txt", "RFC 9116",
        "Contact and policy for security reports (RFC 9116; RFC 8615 for /.well-known/).",
    ),
    StandardPath(
        "/.well-known/csaf/provider-metadata.json", "CSAF 2.0",
        "Where a provider publishes its security advisories (CSAF 2.0, section 7.1.1; RFC 8615).",
    ),
    StandardPath("/metrics", "Prometheus", "Usual address of Prometheus metrics (exposition format convention)."),
    StandardPath(ROBOTS_PATH, "RFC 9309", "Crawler rules (RFC 9309); the paths in it go into the inventory only."),
)  # fmt: skip
STANDARD_TARGETS = frozenset(entry.path for entry in STANDARD_PATHS)


def with_standard_paths(extraction: ExtractionResult, base_url: str) -> ExtractionResult:
    """Add every standard path as a candidate. A path that the code names too keeps its own sources as well."""
    candidates = list(extraction.candidates)
    for entry in STANDARD_PATHS:
        source = SourceRef(file_url=base_url, offset=0, line=0, column=0, pattern=STANDARD_PATTERN, snippet=entry.document)
        index = next((i for i, c in enumerate(candidates) if c.request_target == entry.path), None)
        if index is None:
            candidates.append(
                Candidate(path=entry.path, category="server_page", parametric=False, extraction_confidence="high", sources=[source])
            )
        else:
            candidates[index] = candidates[index].model_copy(update={"sources": [*candidates[index].sources, source]})
    return extraction.model_copy(update={"candidates": candidates})


_RULE = re.compile(rb"^[ \t]*(allow|disallow)[ \t]*:[ \t]*([^#\r\n]*)", re.IGNORECASE)


def robots_paths(body: bytes, robots_url: str) -> list[Candidate]:
    """The Allow and Disallow paths of a robots.txt, for the inventory only (block reason ``robots_txt_inventory_only``).

    ``*`` and ``$`` stay as written (RFC 9309, 2.2.3). Empty values, other hosts and Sitemap lines are ignored. Names
    are shown; query values are masked like everywhere else (D31). The same path is listed once, at its first line.
    """
    found: dict[str, Candidate] = {}
    offset = 0
    for number, line in enumerate(body[:MAX_ROBOTS_BYTES].splitlines(keepends=True), start=1):
        match = _RULE.match(line)
        start, offset = offset, offset + len(line)
        if match is None:
            continue
        value = match.group(2).strip().decode("utf-8", "replace")
        candidate = _candidate(value, robots_url, start + match.start(2), number, line)
        if candidate is not None and candidate.request_target not in found and len(found) < MAX_ROBOTS_PATHS:
            found[candidate.request_target] = candidate
    return list(found.values())


def _candidate(value: str, robots_url: str, offset: int, number: int, line: bytes) -> Candidate | None:
    if not value.startswith("/"):  # RFC 9309: a path starts with "/"; anything else is not a path of this site
        return None
    path, _, query = value.partition("?")
    snippet = mask_text(line.decode("utf-8", "replace").strip())
    source = SourceRef(file_url=robots_url, offset=offset, line=number, column=0, pattern=ROBOTS_PATTERN, snippet=snippet)
    return Candidate(
        path=path,
        query=list(query_params(query)),
        category="server_page",
        parametric=False,
        extraction_confidence="low",
        policy_blocks=[ROBOTS_BLOCK],
        sources=[source],
    )


def source_kind(source: Mapping[str, Any]) -> dict[str, Any]:
    """What a stored source says about where a path comes from, if it is not a place in the JavaScript."""
    if source.get("pattern") == STANDARD_PATTERN:
        return {"document": source["snippet"]}
    if source.get("pattern") == ROBOTS_PATTERN:
        return {"robots_line": source["line"]}
    return {}


def is_robots(request_target: str, content_type: str | None) -> bool:
    return urlsplit(request_target).path == ROBOTS_PATH and (content_type or "").split(";")[0].strip() == "text/plain"
