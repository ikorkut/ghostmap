"""Extractor: find route and endpoint candidates in the collected JavaScript (D2, D3, D4, D9–D13, D15, D18).

How it works:

1. A regex finds a **context** (an ``http.get(`` call, a ``path:`` key, ``navigate([``, ...).
2. :mod:`ghostmap.jsscan` reads the expression at that point (strings, templates, brackets).
3. The expression is split at top-level ``+`` into pieces: constant text, the server base
   (``X.hostServer``), the class base (``this.host``, pattern A) or a dynamic value.
4. The pieces are normalised (D4): dynamic parts become ``{param1}``, ``{param2}``, …; the query is
   split off; constant query values are kept unless they look like secrets (D10).
5. The category comes from the context, not from the shape of the path (D2).
6. Equal candidates are merged; every source location is kept.

Pattern A (D3, D13): ``host=X.hostServer+`/api/X` `` in a class is a service base. ``this.host`` is
replaced by the base of the innermost class around the call, and a local variable by its declaration
in the same method. Both are heuristics, so the result has medium confidence. Whenever the base or
the variable is missing or ambiguous, the candidate is recorded as ``unresolved`` with a reason.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlsplit

from ghostmap.collector import CollectionResult
from ghostmap.jsscan import (
    Expression,
    LineIndex,
    ScanError,
    enclosing_braces,
    parse_template,
    read_expression,
    skip_balanced,
    split_top_level,
    string_value,
)
from ghostmap.models import (
    CONFIDENCE_ORDER,
    Candidate,
    Category,
    Confidence,
    ExtractionResult,
    ExtractionStats,
    QueryParam,
    SourceRef,
    UnextractableRoute,
)
from ghostmap.redaction import looks_like_secret, mask_text

MARK = "\x00"  # stands for one dynamic value while a path is being built
UNRESOLVED_PREFIX = "{unresolved}"
BODYLESS_METHODS = frozenset({"GET", "HEAD", "DELETE"})  # second argument is the options object, not a body

ROUTE_KEYS = frozenset({"component", "loadComponent", "loadChildren", "children", "redirectTo", "canActivate", "canMatch"})
CATEGORY_ORDER = {"server_api": 0, "server_page": 1, "client_route": 2, "external_url": 3, "unclassified": 4, "noise": 5}
SNIPPET_BEFORE = 60
SNIPPET_AFTER = 100
SNIPPET_MAX = 200

_DOTTED_NAME = re.compile(r"^[\w$]+(?:\.[\w$]+)*$")
_IDENTIFIER = re.compile(r"^[\w$]+$")

CLASS_HEADER = re.compile(r"(?<![\w$.\-])class(?:\s+[\w$]+)?(?:\s+extends\s+[^{;]+)?\s*\{")
HOST_ASSIGNMENT = re.compile(r"(?<![\w$.])(this\.)?host\s*=(?![=>])\s*")
DECLARATION = re.compile(r"(?<![\w$.])(?:let|const|var)\s+")
FETCH_CALL = re.compile(r"(?:(?<![\w$.])|(?<![\w$.])(?:window|globalThis|self)\.)fetch(?=\()")
HTTP_CALL = re.compile(r"\.http\.(get|post|put|patch|delete|head)\(")
ROUTER_CALL = re.compile(r"\.(?:forRoot|forChild)\(\s*")
PATH_KEY = re.compile(r"(?<![\w$.])path\s*:\s*(?=[`'\"])")
MATCHER_KEY = re.compile(r"(?<![\w$.])matcher\s*:\s*(?=[\w$])")
NAVIGATE = re.compile(r"\.navigate\(\s*(?=\[)")
NAVIGATE_BY_URL = re.compile(r"\.navigateByUrl\(\s*")
ROUTER_LINK = re.compile(r"[`'\"]routerLink[`'\"]\s*,\s*")
LOCATION = re.compile(r"\blocation\.(?:replace|assign)\(\s*|\blocation\.href\s*=(?!=)\s*")
# A relative link: starts with a letter, digit, "_" or "." and has no scheme ("mailto:"), no space and no fragment.
RELATIVE_LINK = re.compile(r"(?![A-Za-z][A-Za-z0-9+.-]*:)[\w.][^\s#:]*")
ATTRIBUTE_TOKEN = re.compile(r"\s*(?:`[^`]*`|\"[^\"]*\"|'[^']*'|\d+)\s*,")
ATTRIBUTE_LOOKBACK = 2000
HREF = re.compile(r"[`'\"]href[`'\"]\s*,\s*(?=[`'\"])")
URL_KEY = re.compile(r"(?<![\w$.])url\s*:\s*")
PREFIX_KEY = re.compile(r"(?<![\w$.])prefix\s*:\s*(?=[`'\"])")
SUFFIX_KEY = re.compile(r"(?<![\w$.])suffix\s*:\s*([`'\"])([^`'\"\n]*)\1")
UPLOADER_BEFORE = re.compile(r"new\s+[\w$]+\(\s*\{[^{}]*$")
SWEEP_LITERAL = re.compile(r"""(["'`])((?:/|\./|https?://)[^"'`\s]*)\1""")


# --- pieces of a URL expression --------------------------------------------------------------


@dataclass(frozen=True)
class Piece:
    kind: str  # "text", "hostserver", "host" or "dynamic"
    value: str


def _strip_parentheses(term: str) -> str:
    while term.startswith("("):
        try:
            if skip_balanced(term, 0) != len(term):
                break
        except ScanError:
            break
        term = term[1:-1].strip()
    return term


def _name_kind(name: str) -> str:
    if _DOTTED_NAME.match(name):
        if name == "this.host":
            return "host"
        if name == "hostServer" or name.endswith(".hostServer"):
            return "hostserver"
    return "dynamic"


def to_pieces(expression: str) -> list[Piece] | None:
    """Split a URL expression into pieces, or return ``None`` if it cannot be read."""
    terms = split_top_level(expression, "+")
    if terms is None or any(term == "" for term in terms):
        return None
    pieces: list[Piece] = []
    for raw_term in terms:
        term = _strip_parentheses(raw_term)
        if term[:1] in ("'", '"'):
            value = string_value(term)
            if value is None:
                return None
            pieces.append(Piece("text", value))
        elif term[:1] == "`":
            parts = parse_template(term)
            if parts is None:
                return None
            for part in parts:
                pieces.append(Piece("text", part.value) if part.kind == "text" else Piece(_name_kind(part.value), part.value))
        else:
            pieces.append(Piece(_name_kind(term), term))
    return _tidy(pieces)


def _tidy(pieces: list[Piece]) -> list[Piece]:
    """A base only counts at the start; neighbouring text pieces are joined."""
    tidy: list[Piece] = []
    for index, piece in enumerate(pieces):
        if index > 0 and piece.kind in ("hostserver", "host"):
            piece = Piece("dynamic", piece.value)
        if tidy and piece.kind == "text" and tidy[-1].kind == "text":
            tidy[-1] = Piece("text", tidy[-1].value + piece.value)
        elif piece.kind != "text" or piece.value:
            tidy.append(piece)
    return tidy


def _with_marks(pieces: list[Piece]) -> str:
    return "".join(piece.value if piece.kind == "text" else MARK for piece in pieces)


# --- normalisation (D4, D10) ------------------------------------------------------------------------


@dataclass(frozen=True)
class NormalizedUrl:
    kind: str  # "path", "external", "host_relative" or "no_constant_prefix"
    path: str = ""
    query: tuple[QueryParam, ...] = ()
    parametric: bool = False


def _number_marks(text: str) -> tuple[str, int]:
    count = 0

    def replace(_match: re.Match[str]) -> str:
        nonlocal count
        count += 1
        return f"{{param{count}}}"

    return re.sub(MARK, replace, text), count


def _parse_query(raw_query: str) -> tuple[tuple[QueryParam, ...], bool]:
    params: list[QueryParam] = []
    dynamic = False
    for item in raw_query.split("&"):
        if not item:
            continue
        name, _, value = item.partition("=")
        if MARK in name:
            params.append(QueryParam(name="{dynamic}", kind="dynamic"))
            dynamic = True
        elif MARK in value:
            params.append(QueryParam(name=name, kind="dynamic"))
            dynamic = True
        elif looks_like_secret(value, name):
            params.append(QueryParam(name=name, kind="masked"))
        else:
            params.append(QueryParam(name=name, kind="constant", value=value))
    return tuple(params), dynamic


def _finish_path(raw_path: str, raw_query: str) -> NormalizedUrl:
    path = re.sub(r"/{2,}", "/", raw_path) or "/"
    if not path.startswith("/"):
        path = "/" + path
    path, marks = _number_marks(path)
    query, dynamic_query = _parse_query(raw_query)
    return NormalizedUrl("path", path, query, parametric=marks > 0 or dynamic_query)


def _split_query(raw: str) -> tuple[str, str]:
    raw = raw.split("#", 1)[0]
    path, _, query = raw.partition("?")
    return path, query


def _origin(url: str) -> tuple[str, str | None, int | None]:
    parts = urlsplit(url)
    return parts.scheme.lower(), parts.hostname, parts.port


def normalize_url(pieces: list[Piece], base_origin: tuple[str, str | None, int | None]) -> NormalizedUrl:
    """Turn pieces into a normalised path (or external URL) with its query (D4)."""
    base = pieces[0].kind if pieces and pieces[0].kind in ("hostserver", "host") else None
    raw = _with_marks(pieces[1:] if base else pieces)

    if base == "hostserver":
        return _finish_path(*_split_query(raw))
    if base == "host":
        result = _finish_path(*_split_query(raw))
        path = UNRESOLVED_PREFIX + (result.path if result.path != "/" or raw.startswith("/") else "")
        return NormalizedUrl("host_relative", path, result.query, result.parametric)

    if raw.startswith(("http://", "https://", "//")):
        return _absolute(raw, base_origin)
    if raw.startswith("../"):
        raw = raw[2:]
    elif raw.startswith("./"):
        raw = raw[1:]
    if raw.startswith("/"):
        return _finish_path(*_split_query(raw))
    return NormalizedUrl("no_constant_prefix")


def _absolute(raw: str, base_origin: tuple[str, str | None, int | None]) -> NormalizedUrl:
    with_scheme = f"{base_origin[0]}:{raw}" if raw.startswith("//") else raw
    constant_prefix = with_scheme.split(MARK, 1)[0]
    parts = urlsplit(constant_prefix)
    authority_end = with_scheme.find("/", len(parts.scheme) + 3)
    authority_complete = authority_end != -1 and MARK not in with_scheme[:authority_end]
    try:
        same_origin = authority_complete and _origin(constant_prefix) == base_origin
    except ValueError:
        same_origin = False
    if same_origin:
        return _finish_path(*_split_query(with_scheme[authority_end:]))
    url_part, query_part = _split_query(with_scheme)
    url, marks = _number_marks(url_part)
    query, dynamic_query = _parse_query(query_part)
    return NormalizedUrl("external", url, query, parametric=marks > 0 or dynamic_query)


def normalize_route(segments: list[str]) -> tuple[str, bool]:
    """Join client route segments (with MARK for dynamic values) into ``/a/{param1}`` form.

    Angular parameter names are kept: ``:addressId`` becomes ``{addressId}`` (D12).
    """
    joined = "/".join(segment.strip("/") for segment in segments if segment.strip("/"))
    path = "/" + joined
    path = re.sub(r"/{2,}", "/", path)
    path, marks = _number_marks(path)
    renamed = re.sub(r"(?<=/):([\w$]+)", r"{\1}", path)
    return renamed, marks > 0 or renamed != path


# --- scanning one file ----------------------------------------------------------------------------


@dataclass
class _Found:
    path: str
    category: Category
    confidence: Confidence
    pattern: str
    offset: int
    query: tuple[QueryParam, ...] = ()
    parametric: bool = False
    http_method: str | None = None
    unresolved_reason: str | None = None  # set only for unresolved candidates
    service_base: bool = False
    noise_rule: str | None = None
    has_runtime_params: bool = False


@dataclass
class _ClassScope:
    """A class body and the bases assigned to ``host`` in it (``None`` = not readable as a base)."""

    start: int
    end: int
    bases: list[list[Piece] | None] = field(default_factory=list)


@dataclass
class FileScan:
    """Everything found in one JavaScript file."""

    found: list[_Found] = field(default_factory=list)
    unextractable: list[tuple[int, str]] = field(default_factory=list)  # (offset, pattern)
    expressions_read: int = 0
    expressions_unreadable: int = 0


class _Scanner:
    def __init__(self, src: str, base_origin: tuple[str, str | None, int | None], document_base: str | None) -> None:
        self.src = src
        self.base_origin = base_origin
        self.document_base = document_base  # path relative links resolve against; None: they are not resolved
        self.result = FileScan()
        self.consumed: list[tuple[int, int]] = []
        self.classes: list[_ClassScope] = []
        self.unreadable_classes: list[int] = []

    # helpers

    def expression_at(self, start: int) -> Expression | None:
        self.result.expressions_read += 1
        expression = read_expression(self.src, start)
        if expression is None:
            self.result.expressions_unreadable += 1
            return None
        self.consumed.append((start, expression.end))
        return expression

    def pieces_of(self, expression: Expression) -> list[Piece] | None:
        pieces = to_pieces(expression.text)
        if pieces is None:
            self.result.expressions_unreadable += 1
        return pieces

    def is_consumed(self, offset: int) -> bool:
        return any(start <= offset < end for start, end in self.consumed)

    def add(self, found: _Found) -> None:
        self.result.found.append(found)

    def add_url(
        self,
        url: NormalizedUrl,
        offset: int,
        pattern: str,
        category: Category,
        confidence: Confidence,
        method: str | None,
        reason: str = "context_not_supported",
        has_runtime_params: bool = False,
    ) -> None:
        if url.kind == "external":
            category = "external_url"
        elif url.kind == "host_relative":
            self.add(
                _Found(
                    url.path,
                    category,
                    "low",
                    pattern,
                    offset,
                    url.query,
                    url.parametric,
                    method,
                    unresolved_reason=reason,
                    has_runtime_params=has_runtime_params,
                )
            )
            return
        elif url.kind != "path":
            return
        self.add(
            _Found(
                url.path,
                category,
                confidence,
                pattern,
                offset,
                url.query,
                url.parametric,
                method,
                has_runtime_params=has_runtime_params,
            )
        )

    # patterns

    def run(self) -> FileScan:
        self.find_classes()
        self.service_bases()
        self.http_calls()
        self.fetch_calls()
        self.route_arrays()
        self.route_objects()
        self.matchers()
        self.navigation()
        self.router_links()
        self.locations()
        self.hrefs()
        self.url_options()
        self.translation_prefixes()
        self.sweep()
        return self.result

    # pattern A: classes, service bases and local variables (D3, D13)

    def find_classes(self) -> None:
        for match in CLASS_HEADER.finditer(self.src):
            start = match.end() - 1
            try:
                self.classes.append(_ClassScope(start, skip_balanced(self.src, start)))
            except ScanError:
                self.unreadable_classes.append(start)

    def class_around(self, offset: int) -> _ClassScope | None:
        """Innermost class around ``offset``; ``None`` if there is none or its boundary is uncertain."""
        around = [scope for scope in self.classes if scope.start < offset < scope.end]
        scope = max(around, key=lambda item: item.start, default=None)
        if scope is None or any(scope.start < start < offset for start in self.unreadable_classes):
            return None
        return scope

    def service_bases(self) -> None:
        """Find every ``host=X.hostServer+`…` ``. All assignments are read before any is judged."""
        found: list[tuple[Expression, list[Piece], bool]] = []
        for match in HOST_ASSIGNMENT.finditer(self.src):
            self.result.expressions_read += 1
            expression = read_expression(self.src, match.end())
            pieces = to_pieces(expression.text) if expression and expression.text else None
            if pieces is None:
                self.result.expressions_unreadable += 1
            is_base = bool(pieces) and pieces[0].kind == "hostserver"
            scope = self.class_around(match.start())
            belongs = scope is not None and (match.group(1) is not None or self._is_class_field(scope, match.start()))
            if scope is not None and belongs:
                scope.bases.append(pieces if is_base else None)
            if expression is not None and pieces and is_base:
                self.consumed.append((match.end(), expression.end))
                if len(pieces) > 1:  # "host=this.hostServer" alone is the server root, not an API address
                    found.append((expression, pieces, belongs))
        for expression, pieces, belongs in found:
            reason = self.class_base(expression.start)[1] if belongs else "class_not_found"
            url = normalize_url(pieces, self.base_origin)
            confidence: Confidence = "low" if reason else "medium"
            self.add(
                _Found(
                    url.path,
                    "server_api",
                    confidence,
                    "A_service_base",
                    expression.start,
                    url.query,
                    url.parametric,
                    unresolved_reason=reason,
                    service_base=True,
                )
            )

    def _is_class_field(self, scope: _ClassScope, offset: int) -> bool:
        """``host=`` directly in the class body, not a local variable inside a method."""
        before = self.src[scope.start : offset].rstrip()
        return before.endswith(("{", ";", "}")) and not enclosing_braces(self.src, scope.start + 1, scope.end, offset)

    def class_base(self, offset: int) -> tuple[list[Piece] | None, str | None]:
        """Pieces of the service base for ``this.host`` at ``offset``, or ``None`` and the reason."""
        scope = self.class_around(offset)
        if scope is None:
            return None, "class_not_found"
        if not scope.bases:
            return None, "base_not_in_class"
        first = scope.bases[0]
        if first is None or any(base is None for base in scope.bases):
            return None, "base_not_readable"
        if any(base[1:] != first[1:] for base in scope.bases if base is not None):
            return None, "several_bases_in_class"
        return first, None

    def variable_value(self, name: str, offset: int) -> tuple[list[Piece] | None, str | None]:
        """Pieces of the one declaration of ``name`` before ``offset`` in the same method."""
        scope = self.class_around(offset)
        braces = enclosing_braces(self.src, scope.start + 1, scope.end, offset) if scope else []
        if scope is None or not braces:
            return None, "variable_not_found"
        method_start = braces[0] + 1
        declarations = [
            value
            for value in _declarations(self.src, method_start, offset, name)
            if set(enclosing_braces(self.src, scope.start + 1, scope.end, value.start)) <= set(braces)
        ]
        if not declarations:
            return None, "variable_not_found"
        if len(declarations) > 1 or _is_rebound(self.src[method_start:offset], name):
            return None, "variable_ambiguous"
        pieces = to_pieces(declarations[0].text)
        if not pieces or pieces[0].kind == "dynamic":
            return None, "variable_not_constant"
        self.consumed.append((declarations[0].start, declarations[0].end))
        return pieces, None

    def resolve(self, pieces: list[Piece], offset: int) -> tuple[list[Piece], str | None, str | None]:
        """Replace a leading local variable and ``this.host``. Returns pieces, pattern name, reason.

        If something cannot be resolved, the result starts with a ``host`` piece, which
        :func:`normalize_url` turns into ``{unresolved}``.
        """
        pattern: str | None = None
        if pieces[0].kind == "dynamic" and _IDENTIFIER.match(pieces[0].value):
            pattern = "A_local_variable"
            value, reason = self.variable_value(pieces[0].value, offset)
            if value is None:
                return [Piece("host", pieces[0].value), *pieces[1:]], pattern, reason
            pieces = _tidy([*value, *pieces[1:]])
        if pieces[0].kind == "host":
            pattern = pattern or "A_class_host"
            base, reason = self.class_base(offset)
            if base is None:
                return pieces, pattern, reason
            pieces = _tidy([*base, *pieces[1:]])
        return pieces, pattern, None

    def http_calls(self) -> None:
        for match in HTTP_CALL.finditer(self.src):
            expression = self.expression_at(match.end())
            if expression is None or not expression.text:
                continue
            pieces = self.pieces_of(expression)
            if not pieces:
                continue
            method = match.group(1).upper()
            pieces, heuristic, reason = self.resolve(pieces, expression.start)
            url = normalize_url(pieces, self.base_origin)
            pattern = heuristic or _http_pattern(expression.text, pieces)
            confidence: Confidence = "medium" if heuristic else "high"
            self.add_url(
                url,
                expression.start,
                pattern,
                "server_api",
                confidence,
                method,
                reason or "context_not_supported",
                method in BODYLESS_METHODS and _has_params_option(self.src, expression.end),
            )

    def fetch_calls(self) -> None:
        """Calls of the browser's ``fetch(url, options)``. ``this.fetch(`` is a library's own method."""
        for match in FETCH_CALL.finditer(self.src):
            if _is_function_definition(self.src, match.end()):
                continue
            expression = self.expression_at(match.end() + 1)
            pieces = self.pieces_of(expression) if expression and expression.text else None
            if expression is None or not pieces:
                continue
            pieces, heuristic, reason = self.resolve(pieces, expression.start)
            self.add_url(
                normalize_url(pieces, self.base_origin),
                expression.start,
                heuristic or "F_fetch",
                "server_api",
                "medium" if heuristic else "high",
                _fetch_method(self.src, expression.end),
                reason or "context_not_supported",
            )

    def route_arrays(self) -> None:
        for match in ROUTER_CALL.finditer(self.src):
            array_start = self._route_array_start(match.end())
            if array_start is None:
                continue
            self.result.expressions_read += 1
            try:
                array_end = skip_balanced(self.src, array_start)
            except ScanError:
                self.result.expressions_unreadable += 1
                continue
            self.consumed.append((array_start, array_end))
            self._walk_routes(array_start, array_end, prefix="")

    def _route_array_start(self, index: int) -> int | None:
        if self.src.startswith("[", index):
            return index
        name = re.match(r"[\w$]+", self.src[index:])
        if name is None:
            return None
        definition = re.search(r"(?<![\w$.])" + re.escape(name.group(0)) + r"\s*=\s*\[", self.src)
        return definition.end() - 1 if definition else None

    def _walk_routes(self, array_start: int, array_end: int, prefix: str) -> None:
        for element, offset in _split_with_offsets(self.src, array_start + 1, array_end - 1):
            if not element.startswith("{"):
                continue
            entries = _object_entries(self.src, offset)
            if "path" in entries:
                value_text, value_offset = entries["path"]
                value = string_value(value_text)
                if value is None:
                    continue
                if value == "**":
                    self.add(_Found("**", "noise", "high", "R_route_array", value_offset, noise_rule="route_wildcard"))
                    continue
                path, parametric = normalize_route([prefix, value])
                self.add(_Found(path, "client_route", "high", "R_route_array", value_offset, parametric=parametric))
                if "children" in entries and entries["children"][0].startswith("["):
                    child_text, child_offset = entries["children"]
                    self._walk_routes(child_offset, child_offset + len(child_text), prefix=path)

    def route_objects(self) -> None:
        """``path:`` keys outside a recognised route array (for example in lazy chunks)."""
        for match in PATH_KEY.finditer(self.src):
            if self.is_consumed(match.start()) or not _is_object_key(self.src, match.start()):
                continue
            expression = self.expression_at(match.end())
            value = string_value(expression.text) if expression else None
            if expression is None or value is None:
                continue
            keys = _sibling_keys(self.src, match.start(), expression.end)
            if keys & ROUTE_KEYS:
                if value == "**":
                    self.add(_Found("**", "noise", "medium", "R_route_object", expression.start, noise_rule="route_wildcard"))
                else:
                    path, parametric = normalize_route([value])
                    self.add(_Found(path, "client_route", "medium", "R_route_object", expression.start, parametric=parametric))
            else:
                self.add(_Found(value, "noise", "medium", "R_route_object", expression.start, noise_rule="library_path_option"))

    def matchers(self) -> None:
        for match in MATCHER_KEY.finditer(self.src):
            if not _is_object_key(self.src, match.start()):
                continue
            self.result.unextractable.append((match.start(), "R_matcher"))

    def navigation(self) -> None:
        for match in NAVIGATE.finditer(self.src):
            self.result.expressions_read += 1
            try:
                end = skip_balanced(self.src, match.end())
            except ScanError:
                self.result.expressions_unreadable += 1
                continue
            self.consumed.append((match.end(), end))
            elements = split_top_level(self.src[match.end() + 1 : end - 1], ",")
            self._add_route(elements, match.end(), "N_navigate", "high")
        for match in NAVIGATE_BY_URL.finditer(self.src):
            expression = self.expression_at(match.end())
            if expression is not None and expression.text:
                self._add_route([expression.text], expression.start, "N_navigate", "high")

    def router_links(self) -> None:
        for match in ROUTER_LINK.finditer(self.src):
            expression = self.expression_at(match.end())
            if expression is None or not expression.text:
                continue
            text = expression.text
            if text.startswith("["):
                elements = split_top_level(text[1:-1], ",")
            elif re.match(r"^[\w$]+\(", text) and text.endswith(")"):
                elements = split_top_level(text[text.index("(") + 1 : -1], ",")
            else:
                elements = [text]
            self._add_route(elements, expression.start, "L_router_link", "medium")

    def _add_route(self, elements: list[str] | None, offset: int, pattern: str, confidence: Confidence) -> None:
        if not elements:
            return
        segments: list[str] = []
        for element in elements:
            pieces = to_pieces(element) if element else None
            if pieces is None:
                return
            segments.append(_with_marks(pieces))
        if not segments[0].startswith("/"):
            return
        path, parametric = normalize_route(segments)
        self.add(_Found(path, "client_route", confidence, pattern, offset, parametric=parametric))

    def add_hash_route(self, pieces: list[Piece], offset: int, pattern: str, confidence: Confidence) -> bool:
        """If the value is a hash-routing link (``/#/x``), record it as a client route and return True."""
        if len(pieces) != 1 or pieces[0].kind != "text":
            return False
        route = _hash_route(pieces[0].value)
        if route is None:
            return False
        path, parametric = normalize_route([route.split("?", 1)[0]])
        self.add(_Found(path, "client_route", confidence, pattern, offset, parametric=parametric))
        return True

    def locations(self) -> None:
        for match in LOCATION.finditer(self.src):
            expression = self.expression_at(match.end())
            pieces = self.pieces_of(expression) if expression and expression.text else None
            if expression is None or not pieces or self.add_hash_route(pieces, expression.start, "P_location", "high"):
                continue
            url = normalize_url(pieces, self.base_origin)
            self.add_url(url, expression.start, "P_location", "server_page", "high", "GET")

    def hrefs(self) -> None:
        for match in HREF.finditer(self.src):
            expression = self.expression_at(match.end())
            value = string_value(expression.text) if expression else None
            if expression is None or value is None:
                continue
            if not value.startswith(("/", "./", "http://", "https://", "#/")):
                if _is_attribute_pair(self.src, match.start()):
                    self.relative_href(value, expression.start)
                continue
            if self.add_hash_route([Piece("text", value)], expression.start, "H_href", "medium"):
                continue
            url = normalize_url([Piece("text", value)], self.base_origin)
            self.add_url(url, expression.start, "H_href", "server_page", "medium", "GET")

    def relative_href(self, value: str, offset: int) -> None:
        """``ftp/legal.md`` in a compiled template: resolved against the document's base, as a browser does."""
        path = resolve_relative(value, self.document_base) if self.document_base is not None else None
        if path is not None:
            url = normalize_url([Piece("text", path)], self.base_origin)
            self.add_url(url, offset, "H_href_relative", "server_page", "medium", "GET")

    def url_options(self) -> None:
        for match in URL_KEY.finditer(self.src):
            if not _is_object_key(self.src, match.start()):
                continue
            expression = self.expression_at(match.end())
            pieces = self.pieces_of(expression) if expression and expression.text else None
            if expression is None or not pieces:
                continue
            url = normalize_url(pieces, self.base_origin)
            if pieces[0].kind == "hostserver":
                before = self.src[max(0, match.start() - 60) : match.start()]
                if UPLOADER_BEFORE.search(before):
                    self.add_url(url, expression.start, "U_uploader_url", "server_api", "medium", "POST")
                else:
                    self.add_url(url, expression.start, "U_url_option", "server_api", "medium", None)
            elif self.add_hash_route(pieces, expression.start, "H_relative_url", "medium"):
                continue
            elif pieces[0].kind == "text" and pieces[0].value.startswith(("/", "./", "http://", "https://")):
                self.add_url(url, expression.start, "H_relative_url", "server_page", "medium", "GET")

    def translation_prefixes(self) -> None:
        for match in PREFIX_KEY.finditer(self.src):
            if not _is_object_key(self.src, match.start()):
                continue
            expression = self.expression_at(match.end())
            prefix = string_value(expression.text) if expression else None
            if expression is None or prefix is None or not prefix.startswith("/"):
                continue
            suffix = SUFFIX_KEY.search(self.src, expression.end, expression.end + 200)
            if suffix is None:
                self.add(_Found(prefix, "noise", "medium", "I_prefix_suffix", expression.start, noise_rule="prefix_only"))
                continue
            url = _finish_path(*_split_query(prefix + MARK + suffix.group(2)))
            self.add(_Found(url.path, "server_page", "medium", "I_prefix_suffix", expression.start, url.query, True))

    def sweep(self) -> None:
        """Every remaining string that looks like a path or URL gets a low-confidence category or a noise rule."""
        for match in SWEEP_LITERAL.finditer(self.src):
            if self.is_consumed(match.start()):
                continue
            value = match.group(2)
            rule = _noise_rule(self.src, match.start(), match.end(), value)
            if rule is not None:
                self.add(_Found(value, "noise", "low", "S_sweep", match.start(), noise_rule=rule))
                continue
            pieces = to_pieces(match.group(0))
            if not pieces or self.add_hash_route(pieces, match.start(), "S_sweep", "low"):
                continue
            url = normalize_url(pieces, self.base_origin)
            self.add_url(url, match.start(), "S_sweep", _category_by_shape(url.path), "low", None)


_HASH_ROUTE = re.compile(r"^(?:\.?/)?#(/.*)$")


def _hash_route(value: str) -> str | None:
    """``/#/wallet-web3`` -> ``/wallet-web3``: with hash routing this is a client route, not a server page."""
    match = _HASH_ROUTE.match(value)
    return match.group(1) if match else None


def _http_pattern(text: str, pieces: list[Piece]) -> str:
    has_dynamic = any(piece.kind == "dynamic" for piece in pieces)
    if text.startswith("`"):
        return "C_hostserver_template" if pieces[0].kind == "hostserver" else "C_literal_template"
    if has_dynamic:
        return "D_dynamic_suffix"
    return "B_hostserver_concat" if pieces[0].kind == "hostserver" else "B_literal_path"


def _category_by_shape(path: str) -> Category:
    """Only for sweep results, which have no context (low confidence, D2)."""
    if path.startswith(("/rest/", "/api/")) or path in ("/rest", "/api"):
        return "server_api"
    if re.search(r"\.[A-Za-z0-9]{1,5}$", path):
        return "server_page"
    return "unclassified"  # the shape alone does not make a string a route (D18)


def _previous_text(src: str, index: int, length: int = 40) -> str:
    return src[max(0, index - length) : index]


def _noise_rule(src: str, start: int, end: int, value: str) -> str | None:
    """The noise rules from the research (section 5), applied to sweep results."""
    before = _previous_text(src, start).rstrip()
    after = src[end : end + 5].lstrip()
    if re.search(r"(?:\bfrom|\bimport\s*\(?)\s*$", before) or re.search(r"\.(?:m?js|css)(?:\?.*)?$", value):
        return "module_file"
    if re.search(r"(?:\bpath\s*:|\.path\s*\|\|)\s*$", before):
        return "library_path_option"
    if re.search(r"\bprefix\s*:\s*$", before):
        return "prefix_only"
    if re.fullmatch(r"/\d+", value):
        return "ui_fraction"
    if re.fullmatch(r"/+", value):
        return "bare_slash"
    if re.fullmatch(r"https?://", value):
        return "incomplete_url"
    if not value.startswith(("http://", "https://")) and (before.endswith("+") or after.startswith("+")):
        return "concat_fragment"
    return None


def _split_with_offsets(src: str, start: int, end: int) -> list[tuple[str, int]]:
    parts = split_top_level(src[start:end], ",") or []
    result: list[tuple[str, int]] = []
    cursor = start
    for part in parts:
        if not part:
            continue
        offset = src.find(part, cursor, end)
        if offset == -1:
            continue
        result.append((part, offset))
        cursor = offset + len(part)
    return result


def _object_entries(src: str, offset: int) -> dict[str, tuple[str, int]]:
    """Top-level ``key: value`` entries of the object literal starting at ``offset``."""
    try:
        end = skip_balanced(src, offset)
    except ScanError:
        return {}
    entries: dict[str, tuple[str, int]] = {}
    for entry, entry_offset in _split_with_offsets(src, offset + 1, end - 1):
        key = re.match(r"([\w$]+)\s*:\s*", entry)
        if key:
            entries[key.group(1)] = (entry[key.end() :], entry_offset + key.end())
    return entries


def _declarations(src: str, start: int, end: int, name: str) -> list[Expression]:
    """Values of ``let|const|var name=…`` between ``start`` and ``end`` (also ``let a=1,name=…``)."""
    values: list[Expression] = []
    for keyword in DECLARATION.finditer(src, start, end):
        position = keyword.end()
        while position < end:
            declarator = read_expression(src, position)
            if declarator is None:
                break
            head = re.match(r"([\w$]+)\s*=(?!=)\s*", declarator.text)
            if head and head.group(1) == name:
                values.append(Expression(declarator.text[head.end() :], declarator.start + head.end(), declarator.end))
            if not src.startswith(",", declarator.end):
                break
            position = declarator.end + 1
    return values


def _is_rebound(code: str, name: str) -> bool:
    """Is ``name`` assigned more than once, or also a function parameter, in ``code``?"""
    word = r"(?<![\w$.])" + re.escape(name) + r"(?![\w$])"
    assignments = re.findall(word + r"\s*\+?=(?![=>])", code)
    parameter = re.search(word + r"\s*=>|\([^()]*" + word + r"[^()]*\)\s*=>|function[^(]*\([^()]*" + word, code)
    return len(assignments) > 1 or parameter is not None


def _is_attribute_pair(src: str, start: int) -> bool:
    """Is the ``href`` at ``start`` a name followed by its value in an Angular attribute array?

    In a compiled template, ``[`href`,`ftp/legal.md`,`aria-label`,`x`]`` holds name and value pairs. After a number (an
    attribute marker such as ``3`` for bindings), the strings are only names: ``[...,3,`href`,`matTooltip`]``. A pair name
    stands at an even position before any marker.
    """
    opening = src.rfind("[", max(0, start - ATTRIBUTE_LOOKBACK), start)
    if opening == -1:
        return False
    tokens = ATTRIBUTE_TOKEN.findall(src, opening + 1, start)
    if "".join("".join(tokens).split()) != "".join(src[opening + 1 : start].split()):
        return False  # something else than strings and numbers: not an attribute array
    return not any(t.rstrip(",").strip().isdigit() for t in tokens) and len(tokens) % 2 == 0


def _is_object_key(src: str, start: int) -> bool:
    """An object key follows ``{`` or ``,``. Text such as `` `Invalid path: `+s `` does not."""
    return src[max(0, start - 200) : start].rstrip().endswith(("{", ","))


def _is_function_definition(src: str, parenthesis: int) -> bool:
    """``fetch(e,t){…}`` defines a method called fetch, it does not call the browser function."""
    try:
        end = skip_balanced(src, parenthesis)
    except ScanError:
        return False
    return src[end : end + 20].lstrip().startswith("{")


def _fetch_method(src: str, url_end: int) -> str | None:
    """GET without a ``method`` option, otherwise that method. ``None`` if it cannot be read."""
    if not src.startswith(",", url_end):
        return "GET"
    options = read_expression(src, url_end + 1)
    if options is None or not (options.text.startswith("{") and options.text.endswith("}")):
        return None
    entries = split_top_level(options.text[1:-1], ",")
    if entries is None:
        return None
    for entry in entries:
        key = re.match(r"""(["']?)method\1\s*(:|$)""", entry)
        if key:
            value = string_value(entry[key.end() :].strip()) if key.group(2) else None
            return value.upper() if value else None
    return None if any(entry.startswith("...") for entry in entries) else "GET"


def _has_params_option(src: str, url_end: int) -> bool:
    """Is the argument after the URL an object literal with a ``params`` key? Its values are not read."""
    if not src.startswith(",", url_end):
        return False
    options = read_expression(src, url_end + 1)
    if options is None or not (options.text.startswith("{") and options.text.endswith("}")):
        return False
    entries = split_top_level(options.text[1:-1], ",") or []
    return any(re.match(r"""(["']?)params\1\s*(?::|$)""", entry) for entry in entries)


def _sibling_keys(src: str, key_start: int, value_end: int) -> set[str]:
    """Keys next to a ``path:`` key in the same object literal (a heuristic, D2)."""
    keys: set[str] = set()
    before = src[max(0, key_start - 300) : key_start]
    open_brace = before.rfind("{")
    if open_brace != -1 and "}" not in before[open_brace:]:
        keys.update(re.findall(r"(?:^|,)\s*([\w$]+)\s*:", before[open_brace + 1 :]))
    j = value_end
    for _ in range(20):
        if j >= len(src) or src[j] != ",":
            break
        expression = read_expression(src, j + 1)
        if expression is None:
            break
        key = re.match(r"([\w$]+)\s*:", expression.text)
        if key:
            keys.add(key.group(1))
        j = expression.end
    return keys


# --- whole collection ------------------------------------------------------------------------------


def _snippet(src: str, offset: int) -> str:
    text = " ".join(src[max(0, offset - SNIPPET_BEFORE) : offset + SNIPPET_AFTER].split())
    return mask_text(text)[:SNIPPET_MAX]


def scan_source(src: str, base_url: str, document_base: str | None = "/") -> FileScan:
    """Scan one JavaScript source text (used by :func:`extract` and by tests)."""
    return _Scanner(src, _origin(base_url), document_base).run()


def document_base(base_url: str, base_href: str | None) -> str | None:
    """The path relative links of the page resolve against: its ``<base href>``, or else the index page's own URL.

    A base on another origin gives None: links relative to it would leave the target, so they are not resolved.
    """
    index = base_url if base_url.endswith("/") else base_url + "/"
    resolved = urljoin(index, base_href) if base_href else index
    if _origin(resolved) != _origin(index):
        return None
    path = urlsplit(resolved).path or "/"
    return path if path.endswith("/") else path.rsplit("/", 1)[0] + "/"


def resolve_relative(value: str, base: str) -> str | None:
    """Join a relative link to the base path. None for anything that is not a plain relative path."""
    if not value or not RELATIVE_LINK.fullmatch(value) or "{{" in value:
        return None
    path, mark, rest = value.partition("?")
    segments = [s for s in base.split("/") if s]
    for segment in path.split("/"):
        if segment == "..":
            if not segments:
                return None  # would leave the root
            segments.pop()
        elif segment not in ("", "."):
            segments.append(segment)
    joined = "/" + "/".join(segments) + ("/" if path.endswith("/") and segments else "")
    return joined + mark + rest


def extract(collection: CollectionResult) -> ExtractionResult:
    """Extract candidates from every collected JavaScript file."""
    merged: dict[tuple, dict] = {}
    order: dict[tuple, tuple[int, int]] = {}
    unextractable: list[UnextractableRoute] = []
    read = unreadable = 0

    for file_index, file in enumerate(collection.files):
        src = file.content.decode("utf-8", errors="replace")
        lines = LineIndex(src)
        scan = scan_source(src, collection.base_url, document_base(collection.base_url, collection.base_href))
        read += scan.expressions_read
        unreadable += scan.expressions_unreadable

        for found in scan.found:
            line, column = lines.position(found.offset)
            source = SourceRef(
                file_url=file.url,
                offset=found.offset,
                line=line,
                column=column,
                pattern=found.pattern,
                http_method=found.http_method,
                has_runtime_params=found.has_runtime_params,
                snippet=_snippet(src, found.offset),
            )
            key = (found.category, found.path, tuple(sorted((q.name, q.kind, q.value or "") for q in found.query)))
            if key not in merged:
                merged[key] = {
                    "found": found,
                    "sources": [],
                    "methods": set(),
                    "confidence": found.confidence,
                    "reasons": [],
                    "service_base": False,
                }
                order[key] = (file_index, found.offset)
            entry = merged[key]
            entry["sources"].append(source)
            entry["reasons"].append(found.unresolved_reason)
            entry["service_base"] = entry["service_base"] or found.service_base
            if found.http_method:
                entry["methods"].add(found.http_method)
            if CONFIDENCE_ORDER[found.confidence] > CONFIDENCE_ORDER[entry["confidence"]]:
                entry["confidence"] = found.confidence

        for offset, pattern in scan.unextractable:
            line, column = lines.position(offset)
            unextractable.append(
                UnextractableRoute(file_url=file.url, offset=offset, line=line, column=column, pattern=pattern, snippet=_snippet(src, offset))
            )

    _join_unclassified(merged, order)
    for entry in merged.values():
        # One resolved occurrence is enough: the path is then known.
        entry["unresolved"] = all(reason is not None for reason in entry["reasons"])

    redirect_blocked = _redirect_variants(merged, order)
    candidates = [
        Candidate(
            path=entry["found"].path,
            query=list(entry["found"].query),
            category=entry["found"].category,
            parametric=entry["found"].parametric,
            extraction_confidence=entry["confidence"],
            http_methods=sorted(entry["methods"]),
            unresolved=entry["unresolved"],
            unresolved_reasons=sorted(set(entry["reasons"])) if entry["unresolved"] else [],
            service_base=entry["service_base"],
            noise_rule=entry["found"].noise_rule,
            policy_blocks=["redirect_variant_inventory_only"] if key in redirect_blocked else [],
            sources=entry["sources"],
        )
        for key, entry in merged.items()
    ]
    candidates.sort(key=lambda c: (CATEGORY_ORDER[c.category], c.path, c.request_target))
    return ExtractionResult(
        candidates=candidates,
        unextractable=unextractable,
        stats=ExtractionStats(files_scanned=len(collection.files), expressions_read=read, expressions_unreadable=unreadable),
    )


def _join_unclassified(merged: dict[tuple, dict], order: dict[tuple, tuple[int, int]]) -> None:
    """A string without context that equals a known client route is another source of that route."""
    for key in [key for key in merged if key[0] == "unclassified"]:
        route = merged.get(("client_route", *key[1:]))
        if route is not None:
            entry = merged.pop(key)
            del order[key]
            route["sources"].extend(entry["sources"])
            route["reasons"].extend(entry["reasons"])


def _redirect_variants(merged: dict[tuple, dict], order: dict[tuple, tuple[int, int]]) -> set[tuple]:
    """D11: of all ``/redirect?to=…`` candidates only the first one in code order may be probed."""
    redirects = [
        key
        for key, entry in merged.items()
        if entry["found"].path.endswith("/redirect")
        and entry["found"].category in ("server_api", "server_page")
        and any(q.name == "to" for q in entry["found"].query)
    ]
    redirects.sort(key=lambda key: order[key])
    return set(redirects[1:])


# --- parent folders (step 4(b), D30) ---------------------------------------------------------------

PARENT_PATTERN = "D_parent_folder"
_FILE_NAME = re.compile(r"[^/.][^/]*\.[A-Za-z0-9]+")  # a last segment with an extension, e.g. legal.md


def parent_folder(candidate: Candidate) -> str | None:
    """The folder one level above a plain file path: ``/ftp/legal.md`` -> ``/ftp/``. None if there is none."""
    if candidate.category not in ("server_page", "server_api") or candidate.parametric or candidate.unresolved:
        return None
    if candidate.query or any(source.pattern == PARENT_PATTERN for source in candidate.sources):
        return None
    folder, _, name = candidate.path.rpartition("/")
    if not _FILE_NAME.fullmatch(name) or not folder:
        return None  # not a file, or a file in the root: its folder is "/"
    return folder + "/"


def derived_from(folder: str, source: Mapping[str, Any], candidates: Iterable[Mapping[str, Any]]) -> str | None:
    """The file a derived folder comes from, read back from a stored extraction: the candidate in that folder with the
    same place in the JavaScript. None for every source that was not derived."""
    if source.get("pattern") != PARENT_PATTERN:
        return None
    for candidate in candidates:
        path = str(candidate["request_target"])
        if path.rpartition("/")[0] + "/" != folder or path == folder:
            continue
        if any((s["file_url"], s["offset"]) == (source["file_url"], source["offset"]) for s in candidate["sources"]):
            return path
    return None


def with_parent_folders(extraction: ExtractionResult, approved: Callable[[str], bool]) -> ExtractionResult:
    """Add the parent folder of every file path that is approved as a probe, one level, nothing else.

    Only approved files count: a folder must not be derived from a path İdil decided not to request (D30).
    """
    known = {c.path for c in extraction.candidates}
    added: dict[str, Candidate] = {}
    for candidate in extraction.candidates:
        folder = parent_folder(candidate)
        if folder is None or folder in known or folder in added or not approved(candidate.request_target):
            continue
        source = candidate.sources[0].model_copy(update={"pattern": PARENT_PATTERN, "http_method": None})
        added[folder] = Candidate(
            path=folder, category="server_page", parametric=False, extraction_confidence="low", sources=[source]
        )
    if not added:
        return extraction
    candidates = [*extraction.candidates, *added.values()]
    candidates.sort(key=lambda c: (CATEGORY_ORDER[c.category], c.path, c.request_target))
    return extraction.model_copy(update={"candidates": candidates})
