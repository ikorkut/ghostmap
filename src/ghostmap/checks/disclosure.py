"""Information disclosure (D22). Reads field names and patterns; never reports text from a response."""

from __future__ import annotations

import html
import re
from collections.abc import Iterator
from html.parser import HTMLParser
from urllib.parse import unquote, urljoin, urlsplit

from ghostmap.checks.base import Fact, Note, Response, relevant
from ghostmap.redaction import mask_text
from ghostmap.fieldnames import PUBLIC_FIELDS, SENSITIVE_FIELDS, is_sensitive, last_part, words_of  # noqa: F401 (re-exported)

CHECK_IDS = (
    "disclosure.sensitive_fields",
    "disclosure.cache_control",
    "disclosure.challenge_answer",
    "disclosure.version_field",
    "disclosure.server_header",
    "disclosure.stack_trace",
    "disclosure.framework_version",
    "disclosure.source_map",
    "disclosure.directory_listing",
)
NOTHING_TO_CHECK = Note("check.disclosure.no_response", "no suitable response was received")


VALUES_CONTEXT = Note(
    "note.values_not_stored", "values are not stored: a filled field may also hold a masked or sample value"
)
_FIELD_STATES = (
    ("note.fields_filled", "filled", False),
    ("note.fields_empty", "empty in every record", True),
    ("note.fields_unknown", "filled or empty is not known", None),
)
INCOMPLETE = "not all fields were recorded, and the recorded ones are not sensitive"

# Two frames are required, so that one similar line in normal text does not count.
_STACK_FRAMES = {
    "JavaScript": re.compile(r"\bat\s[^\n<>]{0,200}?(?:file://|node:|/|[A-Za-z]:\\)[^\s<>()]+:\d+:\d+"),
    "Java": re.compile(r"\bat\s+[\w.$]+\.[\w$<>]+\([\w$]+\.java:\d+\)"),
    "Python": re.compile(r'File "[^"\n]+", line \d+, in '),
}
_FRAMEWORK_VERSION = re.compile(
    r"(?i)\b(?:express|django|flask|werkzeug|laravel|symfony|spring boot|tomcat|jetty|nginx|apache|php|asp\.net)"
    r"[ /][\^~v]{0,2}\d+\.\d+"
)


def check(responses: list[Response]) -> Iterator[tuple[Response, Fact]]:
    for response in relevant(responses):
        yield response, _server_header(response)
        if response.json_fields is not None:
            sensitive = [name for name in response.json_fields if is_sensitive(name)]
            yield response, _sensitive_fields(response, sensitive)
            yield response, _cache_control(response, sensitive)
            yield response, _version_field(response)
        if _is_captcha_path(response.request_target):
            yield response, _challenge_answer(response)
        if response.is_html and response.status_code == 200 and response.body is not None:
            yield response, _directory_listing(response)
    for response in responses:
        # Canaries show the real error pages. A response equal to a canary's is already covered by it.
        if response.status_code >= 400 and not response.is_default:
            yield from ((response, fact) for fact in _error_page(response))
        if response.role == "source_map":
            yield response, _source_map(response)


def _sensitive_fields(response: Response, sensitive: list[str]) -> Fact:
    check_id = "disclosure.sensitive_fields"
    if not sensitive:
        if not response.fields_complete:
            return Fact(check_id, "inconclusive", "check.disclosure.fields_incomplete", INCOMPLETE)
        return Fact(check_id, "pass", "check.disclosure.no_sensitive_fields", "no field with a sensitive name")
    fields = response.json_fields or {}
    context = [VALUES_CONTEXT]
    for key, label, state in _FIELD_STATES:
        names = [name for name in sensitive if fields[name] is state]
        if names:
            context.append(Note(key, f"{label}: {', '.join(names)}", (("fields", tuple(names)),)))
    context.extend(_field_row(name, fields[name], response.json_shapes.get(name)) for name in sensitive)
    summary = "the response has fields with sensitive names"
    return Fact(check_id, "issue", "check.disclosure.sensitive_fields", summary, tuple(context))


def _field_row(name: str, empty: bool | None, shapes: tuple[str, ...] | None) -> Note:
    """One row of the report: the name, filled or empty, and the shape labels (D32). Never a value."""
    if empty is None:
        return Note("note.field_row.unknown", f"{name}: filled or empty is not known", (("field", name),))
    if empty:
        return Note("note.field_row.empty", f"{name}: empty", (("field", name),))
    # "not_recorded": evidence from before D32; "no_text_value": only true/false, objects or lists
    labels = shapes if shapes is None or shapes else ("no_text_value",)
    labels = labels if labels is not None else ("not_recorded",)
    return Note("note.field_row.filled", f"{name}: filled ({', '.join(labels)})", (("field", name), ("shapes", labels)))


def _cache_control(response: Response, sensitive: list[str]) -> Fact:
    check_id = "disclosure.cache_control"
    if not sensitive:
        if not response.fields_complete:
            return Fact(check_id, "inconclusive", "check.disclosure.fields_incomplete", INCOMPLETE)
        return Fact(check_id, "not_applicable", "check.disclosure.cache_not_needed", "judged only for responses with sensitive fields")
    # no-cache="name" and private="name" protect only single headers, so they do not count.
    directives = {part.strip().lower() for part in ",".join(response.values("cache-control")).split(",")}
    if "no-store" in directives or {"private", "no-cache"} <= directives:
        summary = "Cache-Control protects the response with sensitive fields"
        return Fact(check_id, "pass", "check.disclosure.cache_protected", summary)
    summary = "a response with sensitive fields has neither no-store nor private with no-cache"
    return Fact(check_id, "issue", "check.disclosure.cache_unprotected", summary)


def _is_captcha_path(request_target: str) -> bool:
    parts = request_target.split("?", 1)[0].lower().split("/")
    return any(part == "captcha" or part.endswith("-captcha") for part in parts)


def _challenge_answer(response: Response) -> Fact:
    """Challenge answer disclosed with the challenge. For now only used for captcha paths."""
    check_id = "disclosure.challenge_answer"
    if response.status_code >= 400 or response.json_fields is None:
        return Fact(check_id, "inconclusive", "check.disclosure.challenge_not_json", "the challenge was not returned as JSON")
    answers = [empty for name, empty in response.json_fields.items() if last_part(name).lower() == "answer"]
    if any(empty is not True for empty in answers):
        return Fact(check_id, "issue", "check.disclosure.challenge_answer", "challenge answer disclosed with the challenge")
    if not response.fields_complete:
        return Fact(check_id, "inconclusive", "check.disclosure.not_all_fields", "not all fields were recorded")
    return Fact(check_id, "pass", "check.disclosure.no_challenge_answer", "no filled answer field in the response")


def _version_field(response: Response) -> Fact:
    """Only a top-level ``version``: deeper ones often describe a record and not the application."""
    check_id = "disclosure.version_field"
    if any(name.lower() == "version" for name in response.json_fields or {}):
        return Fact(check_id, "issue", "check.disclosure.version_field", "the response has a top-level version field")
    if not response.fields_complete:
        return Fact(check_id, "inconclusive", "check.disclosure.not_all_fields", "not all fields were recorded")
    return Fact(check_id, "pass", "check.disclosure.no_version_field", "no top-level version field")


def _server_header(response: Response) -> Fact:
    check_id = "disclosure.server_header"
    found = {name: response.values(name) for name in ("server", "x-powered-by") if response.values(name)}
    if not found:
        return Fact(check_id, "pass", "check.disclosure.no_server_header", "no Server or X-Powered-By header")
    has_number = any(re.search(r"\d", value) for values in found.values() for value in values)
    detail = "with a version number" if has_number else "without a version number"
    key = "check.disclosure.server_version" if has_number else "check.disclosure.server_name"
    summary = f"the server software is named {detail} in: {', '.join(found)}"
    return Fact(check_id, "issue", key, summary, params=(("headers", tuple(found)),))


def _error_page(response: Response) -> Iterator[Fact]:
    if response.body is None:
        for check_id in ("disclosure.stack_trace", "disclosure.framework_version"):
            yield Fact(check_id, "inconclusive", "check.disclosure.no_body", "the body of the error response is not available")
        return
    text = html.unescape(response.body.decode("utf-8", errors="replace"))
    kinds = [kind for kind, pattern in _STACK_FRAMES.items() if len(pattern.findall(text)) >= 2]
    if kinds:
        summary = f"error response contains a stack trace ({', '.join(kinds)})"
        params = (("kinds", tuple(kinds)),)
        yield Fact("disclosure.stack_trace", "issue", "check.disclosure.stack_trace", summary, params=params)
    else:
        yield Fact("disclosure.stack_trace", "pass", "check.disclosure.no_stack_trace", "no known stack trace format in the error response")
    if _FRAMEWORK_VERSION.search(text):
        summary = "error response names a framework and its version"
        yield Fact("disclosure.framework_version", "issue", "check.disclosure.framework_version", summary)
    else:
        summary = "no known framework version in the error response"
        yield Fact("disclosure.framework_version", "pass", "check.disclosure.no_framework_version", summary)


# --- directory listing (step 4(a), D29, D33)

# Titles of the listings of Express serve-index, nginx autoindex and Apache Indexes.
_LISTING_TITLE = re.compile(r"\s*(?:index of|listing directory)\s+(/\S*)\s*", re.IGNORECASE)
# D29 addition: these names are marked, never hidden.
SENSITIVE_LOOKING_EXTENSIONS = (".bak", ".key", ".pem", ".kdbx", ".env", ".sql", ".db", ".log")
SENSITIVE_LOOKING_WORDS = ("backup", "password", "secret", "private", "credential")
MAX_LISTED_NAMES = 100


class _ListingParser(HTMLParser):
    """The title and the ``href`` of every link of a page."""

    def __init__(self) -> None:
        super().__init__()
        self.title = ""
        self.links: list[str] = []
        self._in_title = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "title":
            self._in_title = True
        elif tag == "a":
            href = dict(attrs).get("href")
            if href:
                self.links.append(href)

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title += data


def listed_names(folder: str, links: list[str]) -> list[str]:
    """Names of the direct children of ``folder`` among the links, in page order, each once. Nothing is requested."""
    base = folder if folder.endswith("/") else folder + "/"
    names: list[str] = []
    for href in links:
        path = urlsplit(urljoin("http://listing" + base, href))
        if path.netloc != "listing" or not path.path.startswith(base):
            continue  # another host, the parent folder; a sort link such as ?C=N;O=D gives an empty name below
        name = unquote(path.path[len(base) :])
        if name and "/" not in name.rstrip("/") and name not in names:
            names.append(name)
    return names


def is_sensitive_looking(name: str) -> bool:
    lower = name.lower().rstrip("/")
    return lower.endswith(SENSITIVE_LOOKING_EXTENSIONS) or any(word in lower for word in SENSITIVE_LOOKING_WORDS)


def _directory_listing(response: Response) -> Fact:
    """A listing needs both: a title of a known listing form and links to children of the requested folder."""
    check_id = "disclosure.directory_listing"
    parser = _ListingParser()
    parser.feed((response.body or b"").decode("utf-8", errors="replace"))
    folder = urlsplit(response.request_target).path
    names = listed_names(folder, parser.links) if _LISTING_TITLE.fullmatch(" ".join(parser.title.split())) else []
    if not names:
        return Fact(check_id, "pass", "check.disclosure.no_directory_listing", "the answer is not a directory listing")
    marked = [is_sensitive_looking(name) for name in names]
    context = [
        Note("note.listing_count", f"{len(names)} entries, {sum(marked)} look sensitive",
             (("count", len(names)), ("sensitive", sum(marked)))),
    ]  # fmt: skip
    for name, sensitive in list(zip(names, marked, strict=True))[:MAX_LISTED_NAMES]:
        key = "note.listing_entry.sensitive_looking" if sensitive else "note.listing_entry.plain"
        shown = mask_text(name)  # only a part that looks like a secret is masked (D29 addition)
        context.append(Note(key, f"{shown} ({key.rsplit('.', 1)[1]})", (("name", shown),)))
    if len(names) > MAX_LISTED_NAMES:
        context.append(Note("note.listing_more", f"{len(names) - MAX_LISTED_NAMES} more", (("count", len(names) - MAX_LISTED_NAMES),)))
    summary = "the answer is a directory listing; the listed files are never requested"
    return Fact(check_id, "issue", "check.disclosure.directory_listing", summary, tuple(context))


def _source_map(response: Response) -> Fact:
    check_id = "disclosure.source_map"
    if response.is_default:
        summary = "the address gives only the server's default response; there is no source map"
        return Fact(check_id, "pass", "check.disclosure.source_map_default", summary)
    if response.status_code in (401, 403, 404, 410):
        return Fact(check_id, "pass", "check.disclosure.source_map_refused", "the source map is not available")
    if response.status_code == 200:
        in_fields = {"mappings", "sources"} <= set(response.json_fields or {})
        in_body = response.body is not None and b'"mappings"' in response.body and b'"sources"' in response.body
        if in_fields or in_body:
            return Fact(check_id, "issue", "check.disclosure.source_map_readable", "the source map can be read by anyone")
    summary = "the answer is neither a source map nor a clear refusal"
    return Fact(check_id, "inconclusive", "check.disclosure.source_map_unclear", summary)
