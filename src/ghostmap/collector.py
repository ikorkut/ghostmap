"""Collector: fetch the index page and the same-origin JavaScript files it loads.

Design decisions (İdil, see ``docs/decisions.md`` D1):

* depth-0 sources are ``<script src>`` and ``<link rel="modulepreload" href>`` of the index page;
  files they import are depth 1, files those import are depth 2; nothing deeper is fetched,
* imports are followed: static ``import ... from "x"``, ``import "x"``, ``export ... from "x"``
  and dynamic ``import("x")``, in any quote style,
* only the exact origin of the base URL (strict same origin) and only ``.js`` / ``.mjs`` files,
* at most 25 collector requests, the index page included (so at most 24 JavaScript files);
  the global budget in ``scope.py`` stays the final hard limit,
* soft-404 protection: a 200 response that is not served with a JavaScript content type
  (see ``JS_CONTENT_TYPES``, a ``charset`` parameter is allowed) is not a JavaScript file,
* file content is kept in memory for the extractor but never serialised; persistent records
  contain only ``sha256`` and ``size``.

Every reference that is not fetched is recorded in :attr:`CollectionResult.skipped` with a reason,
so the report can show what was left out and why.
"""

from __future__ import annotations

import hashlib
import re
from collections import deque
from html.parser import HTMLParser
from typing import Literal
from urllib.parse import urldefrag, urljoin, urlsplit

from pydantic import BaseModel, ConfigDict, Field

from ghostmap.http import GhostMapClient, HttpResult, RequestFailedError
from ghostmap.redaction import mask_headers
from ghostmap.scope import BudgetExhaustedError, ScopeError, check_url

DEFAULT_BASE_URL = "http://127.0.0.1:3000/"
DEFAULT_MAX_REQUESTS = 25
DEFAULT_MAX_DEPTH = 2

JS_EXTENSIONS = (".js", ".mjs")
JS_CONTENT_TYPES = frozenset(
    {
        "application/javascript",
        "text/javascript",
        "application/x-javascript",
        "text/ecmascript",
        "application/ecmascript",
    }
)

DiscoveredBy = Literal["script_src", "modulepreload", "static_import", "dynamic_import"]
SkipReason = Literal[
    "cross_origin",
    "not_js",
    "bare_specifier",
    "non_literal_import",
    "depth_limit",
    "file_limit",
    "budget_exhausted",
    "request_failed",
    "redirect",
    "unexpected_status",
    "unexpected_content_type",
]


class CollectorError(Exception):
    """The collector cannot run at all (for example the index page could not be fetched)."""


class CollectorLimits(BaseModel):
    """Limits of one collector run."""

    model_config = ConfigDict(frozen=True)

    max_requests: int = Field(default=DEFAULT_MAX_REQUESTS, ge=1)
    max_depth: int = Field(default=DEFAULT_MAX_DEPTH, ge=0)


class CollectedFile(BaseModel):
    """A JavaScript file that was fetched and accepted.

    ``content`` is for the extractor only: it is excluded from ``model_dump`` and
    ``model_dump_json``, so reports and evidence keep only ``sha256`` and ``size``.
    """

    model_config = ConfigDict(frozen=True)

    url: str
    depth: int
    referrer: str
    discovered_by: DiscoveredBy
    status_code: int
    content_type: str
    size: int
    sha256: str
    content: bytes = Field(exclude=True, repr=False)


class SkippedReference(BaseModel):
    """A reference that was found but not fetched or not accepted."""

    model_config = ConfigDict(frozen=True)

    reference: str
    resolved_url: str | None
    referrer: str
    depth: int
    discovered_by: DiscoveredBy
    reason: SkipReason
    detail: str | None = None


class CollectionResult(BaseModel):
    """Everything one collector run found. ``index_html`` is not serialised either."""

    model_config = ConfigDict(frozen=True)

    base_url: str
    index_status: int
    index_size: int
    index_sha256: str
    index_content_type: str | None = None
    index_headers: list[tuple[str, str]] = []  # masked
    index_html: bytes = Field(exclude=True, repr=False)
    base_href: str | None = None  # the index page's <base href>, as written; None if it has none
    files: list[CollectedFile]
    skipped: list[SkippedReference]
    requests_used: int


# --- HTML: depth-0 sources ---------------------------------------------------------------


class _IndexParser(HTMLParser):
    """Collects ``<script src>`` and ``<link rel="modulepreload" href>`` in document order, and the first ``<base href>``."""

    def __init__(self) -> None:
        super().__init__()
        self.sources: list[tuple[str, DiscoveredBy]] = []
        self.base_href: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {name: value for name, value in attrs if value}
        if tag == "base" and "href" in values and self.base_href is None:  # only the first one counts, as in browsers
            self.base_href = values["href"]
        elif tag == "script" and "src" in values:
            self.sources.append((values["src"], "script_src"))
        elif tag == "link" and "href" in values and "modulepreload" in values.get("rel", "").lower().split():
            self.sources.append((values["href"], "modulepreload"))


def find_base_href(html: str) -> str | None:
    """The ``href`` of the first ``<base>`` element of an HTML page, as written, or None."""
    parser = _IndexParser()
    parser.feed(html)
    return parser.base_href


def find_index_sources(html: str) -> list[tuple[str, DiscoveredBy]]:
    """Return the depth-0 references of an HTML page, in document order."""
    parser = _IndexParser()
    parser.feed(html)
    return parser.sources


# --- JavaScript: import references ------------------------------------------------------------

_QUOTED = r"""(["'`])([^"'`\n]+?)\1"""
_STATIC_FROM = re.compile(r"\bfrom\s*" + _QUOTED)  # import {a} from"x" / export * from"x"
_STATIC_BARE = re.compile(r"\bimport\s*" + _QUOTED)  # import"x"
_DYNAMIC_LITERAL = re.compile(r"\bimport\s*\(\s*" + _QUOTED + r"\s*\)")  # import("x")
# A real module specifier has no spaces, commas, "+" or brackets. This drops matches that span
# two string literals in minified code, e.g. `...copied from`,a,`...` gives ",a,".
_SPECIFIER_SHAPE = re.compile(r"^[\w@~.:/-]+$")
# import(x), import(base + x): the argument does not start with a quote. Template literals with
# ${...} are matched by _DYNAMIC_LITERAL and marked non-literal there.
_DYNAMIC_OTHER = re.compile(r"\bimport\s*\(\s*([^\s\"'`)][^)]*)\)")


def find_js_imports(source: str) -> list[tuple[str, DiscoveredBy, bool]]:
    """Return ``(specifier, kind, is_literal)`` for every import in ``source``, in source order.

    ``is_literal`` is False for dynamic imports whose target is computed at runtime
    (a variable or a template literal with ``${...}``); those cannot be followed.
    """
    found: list[tuple[int, str, DiscoveredBy, bool]] = []
    for pattern in (_STATIC_FROM, _STATIC_BARE):
        for match in pattern.finditer(source):
            if _SPECIFIER_SHAPE.match(match.group(2)):
                found.append((match.start(), match.group(2), "static_import", True))
    for match in _DYNAMIC_LITERAL.finditer(source):
        specifier = match.group(2)
        found.append((match.start(), specifier, "dynamic_import", "${" not in specifier))
    for match in _DYNAMIC_OTHER.finditer(source):
        found.append((match.start(), match.group(1), "dynamic_import", False))
    found.sort(key=lambda item: item[0])
    return [(specifier, kind, literal) for _, specifier, kind, literal in found]


# --- helpers ------------------------------------------------------------------------------------


def _origin(url: str) -> tuple[str, str | None, int | None]:
    parts = urlsplit(url)
    return parts.scheme.lower(), parts.hostname, parts.port


def _is_relative_or_url(specifier: str) -> bool:
    """False for bare module names such as ``lodash`` that a browser cannot load by URL."""
    return specifier.startswith(("./", "../", "/")) or bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", specifier))


def _is_js_path(url: str) -> bool:
    return urlsplit(url).path.lower().endswith(JS_EXTENSIONS)


def _media_type(content_type: str | None) -> str:
    """``"text/javascript; charset=utf-8"`` -> ``"text/javascript"``."""
    return (content_type or "").split(";", 1)[0].strip().lower()


def _decode(result: HttpResult) -> str:
    return result.body.decode("utf-8", errors="replace")


class _Queued(BaseModel):
    reference: str
    url: str
    referrer: str
    depth: int
    discovered_by: DiscoveredBy


# --- collector -----------------------------------------------------------------------------------


class _Run:
    """State of one collector run. Kept in a class so each step stays a small method."""

    def __init__(self, client: GhostMapClient, base_url: str, limits: CollectorLimits) -> None:
        self.client = client
        self.base_url = base_url
        self.base_origin = _origin(base_url)
        self.limits = limits
        self.requests_used = 0
        self.queue: deque[_Queued] = deque()
        self.seen: set[str] = set()
        self.files: list[CollectedFile] = []
        self.skipped: list[SkippedReference] = []

    def skip(
        self,
        reference: str,
        resolved_url: str | None,
        referrer: str,
        depth: int,
        discovered_by: DiscoveredBy,
        reason: SkipReason,
        detail: str | None = None,
    ) -> None:
        self.skipped.append(
            SkippedReference(
                reference=reference,
                resolved_url=resolved_url,
                referrer=referrer,
                depth=depth,
                discovered_by=discovered_by,
                reason=reason,
                detail=detail,
            )
        )

    def consider(self, reference: str, referrer: str, depth: int, discovered_by: DiscoveredBy, literal: bool) -> None:
        """Decide whether a reference is queued for fetching or recorded as skipped."""
        if not literal:
            self.skip(reference, None, referrer, depth, discovered_by, "non_literal_import")
            return
        if discovered_by in ("static_import", "dynamic_import") and not _is_relative_or_url(reference):
            self.skip(reference, None, referrer, depth, discovered_by, "bare_specifier")
            return

        url, _fragment = urldefrag(urljoin(referrer, reference))
        if url in self.seen:
            return
        self.seen.add(url)

        if _origin(url) != self.base_origin:
            self.skip(reference, url, referrer, depth, discovered_by, "cross_origin")
        elif not _is_js_path(url):
            self.skip(reference, url, referrer, depth, discovered_by, "not_js")
        elif depth > self.limits.max_depth:
            self.skip(reference, url, referrer, depth, discovered_by, "depth_limit")
        else:
            self.queue.append(
                _Queued(reference=reference, url=url, referrer=referrer, depth=depth, discovered_by=discovered_by)
            )

    def fetch_index(self) -> HttpResult:
        try:
            check_url(self.base_url)
            self.requests_used += 1
            result = self.client.get(self.base_url)
        except (ScopeError, RequestFailedError) as error:
            raise CollectorError(f"index page {self.base_url} could not be fetched: {error}") from error
        if result.status_code != 200:
            raise CollectorError(f"index page {self.base_url} returned status {result.status_code}")
        self.seen.add(self.base_url)
        return result

    def fetch_next(self, item: _Queued) -> None:
        """Fetch one queued file and queue the files it imports."""
        if self.requests_used >= self.limits.max_requests:
            self.skip(item.reference, item.url, item.referrer, item.depth, item.discovered_by, "file_limit")
            return

        self.requests_used += 1
        try:
            result = self.client.get(item.url)
        except BudgetExhaustedError as error:
            self.requests_used -= 1  # the guard refused it, so nothing was sent
            self.skip(item.reference, item.url, item.referrer, item.depth, item.discovered_by, "budget_exhausted", str(error))
            return
        except RequestFailedError as error:
            self.skip(item.reference, item.url, item.referrer, item.depth, item.discovered_by, "request_failed", str(error))
            return

        reason, detail = self._rejection(result)
        if reason is not None:
            self.skip(item.reference, item.url, item.referrer, item.depth, item.discovered_by, reason, detail)
            return

        self.files.append(
            CollectedFile(
                url=item.url,
                depth=item.depth,
                referrer=item.referrer,
                discovered_by=item.discovered_by,
                status_code=result.status_code,
                content_type=result.header("content-type") or "",
                size=len(result.body),
                sha256=hashlib.sha256(result.body).hexdigest(),
                content=result.body,
            )
        )
        for specifier, kind, literal in find_js_imports(_decode(result)):
            self.consider(specifier, item.url, item.depth + 1, kind, literal)

    @staticmethod
    def _rejection(result: HttpResult) -> tuple[SkipReason | None, str | None]:
        """Return why a response is not accepted as a JavaScript file, or ``(None, None)``."""
        if result.redirect is not None:
            return "redirect", f"status {result.status_code} to {result.redirect.target_url}"
        if result.status_code != 200:
            return "unexpected_status", f"status {result.status_code}"
        content_type = result.header("content-type")
        if _media_type(content_type) not in JS_CONTENT_TYPES:
            return "unexpected_content_type", f"content-type {content_type!r}"
        return None, None


def collect(
    client: GhostMapClient,
    base_url: str = DEFAULT_BASE_URL,
    limits: CollectorLimits | None = None,
) -> CollectionResult:
    """Fetch the index page and follow its JavaScript files within ``limits``.

    Raises :class:`CollectorError` if the index page cannot be fetched.
    """
    run = _Run(client, base_url, limits if limits is not None else CollectorLimits())
    index = run.fetch_index()

    for reference, kind in find_index_sources(_decode(index)):
        run.consider(reference, base_url, 0, kind, literal=True)
    while run.queue:
        run.fetch_next(run.queue.popleft())

    return CollectionResult(
        base_url=base_url,
        index_status=index.status_code,
        index_size=len(index.body),
        index_sha256=hashlib.sha256(index.body).hexdigest(),
        index_content_type=index.header("content-type"),
        index_headers=mask_headers(index.headers),
        index_html=index.body,
        base_href=find_base_href(_decode(index)),
        files=run.files,
        skipped=run.skipped,
        requests_used=run.requests_used,
    )
