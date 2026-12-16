"""A small JavaScript reader for minified code (decision D9).

It does not parse JavaScript. It only knows enough to answer one question safely:
"where does this expression (or this bracket) end?". For that it skips over:

* string literals (``'...'`` and ``"..."``) with escapes,
* template literals (`` `...${expr}...` ``), including nested templates inside ``${...}``,
* comments (``// ...`` and ``/* ... */``),
* regular expression literals (``/ab+c/g``), told apart from division by the character before them,
* nested ``()``, ``[]`` and ``{}``.

When the code cannot be read (unterminated string, unbalanced brackets, end of file), the functions
return ``None`` or raise :class:`ScanError` instead of guessing.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from dataclasses import dataclass

OPENERS = "([{"
CLOSERS = ")]}"
MATCHING = {")": "(", "]": "[", "}": "{"}

# After one of these characters a "/" starts a regular expression, not a division.
_REGEX_PRECEDERS = frozenset("(,=:[!&|?{};+-*%<>~^")
_REGEX_KEYWORDS = frozenset(
    {"return", "typeof", "case", "do", "else", "in", "of", "new", "delete", "void", "throw", "instanceof", "yield", "await"}
)
_IDENTIFIER_CHAR = re.compile(r"[\w$]")

MAX_EXPRESSION_LENGTH = 5000


class ScanError(Exception):
    """The code at this position cannot be read safely."""


def _regex_allowed(src: str, index: int) -> bool:
    """Is the ``/`` at ``index`` the start of a regular expression literal?"""
    k = index - 1
    while k >= 0 and src[k].isspace():
        k -= 1
    if k < 0:
        return True
    char = src[k]
    if char in _REGEX_PRECEDERS:
        return True
    if _IDENTIFIER_CHAR.match(char):
        start = k
        while start > 0 and _IDENTIFIER_CHAR.match(src[start - 1]):
            start -= 1
        return src[start : k + 1] in _REGEX_KEYWORDS
    return False


def skip_string(src: str, index: int) -> int:
    """``src[index]`` is ``'`` or ``"``. Return the index just after the closing quote."""
    quote = src[index]
    j = index + 1
    while j < len(src):
        char = src[j]
        if char == "\\":
            j += 2
            continue
        if char == quote:
            return j + 1
        if char == "\n":
            raise ScanError(f"unterminated string at {index}")
        j += 1
    raise ScanError(f"unterminated string at {index}")


def skip_template(src: str, index: int) -> int:
    """``src[index]`` is a backtick. Return the index just after the closing backtick."""
    j = index + 1
    while j < len(src):
        char = src[j]
        if char == "\\":
            j += 2
        elif char == "`":
            return j + 1
        elif char == "$" and src.startswith("{", j + 1):
            j = skip_balanced(src, j + 1)
        else:
            j += 1
    raise ScanError(f"unterminated template literal at {index}")


def skip_comment(src: str, index: int) -> int | None:
    """If a comment starts at ``index``, return the index after it; otherwise ``None``."""
    if src.startswith("//", index):
        end = src.find("\n", index)
        return len(src) if end == -1 else end
    if src.startswith("/*", index):
        end = src.find("*/", index + 2)
        if end == -1:
            raise ScanError(f"unterminated comment at {index}")
        return end + 2
    return None


def skip_regex(src: str, index: int) -> int:
    """``src[index]`` is the ``/`` that opens a regex literal. Return the index after its flags."""
    j = index + 1
    in_class = False
    while j < len(src):
        char = src[j]
        if char == "\\":
            j += 2
            continue
        if char == "\n":
            raise ScanError(f"unterminated regex literal at {index}")
        if in_class:
            in_class = char != "]"
        elif char == "[":
            in_class = True
        elif char == "/":
            j += 1
            while j < len(src) and src[j].isalpha():
                j += 1
            return j
        j += 1
    raise ScanError(f"unterminated regex literal at {index}")


def _skip_token(src: str, index: int) -> int | None:
    """Skip a string, template, comment or regex starting at ``index``; ``None`` if none starts there."""
    char = src[index]
    if char in "'\"":
        return skip_string(src, index)
    if char == "`":
        return skip_template(src, index)
    if char == "/":
        after_comment = skip_comment(src, index)
        if after_comment is not None:
            return after_comment
        if _regex_allowed(src, index):
            return skip_regex(src, index)
    return None


def skip_balanced(src: str, index: int) -> int:
    """``src[index]`` is ``(``, ``[`` or ``{``. Return the index just after the matching closer."""
    if src[index] not in OPENERS:
        raise ScanError(f"no opening bracket at {index}")
    stack = [src[index]]
    j = index + 1
    while j < len(src):
        after = _skip_token(src, j)
        if after is not None:
            j = after
            continue
        char = src[j]
        if char in OPENERS:
            stack.append(char)
        elif char in CLOSERS:
            if stack.pop() != MATCHING[char]:
                raise ScanError(f"mismatched {char!r} at {j}")
            if not stack:
                return j + 1
        j += 1
    raise ScanError(f"unbalanced bracket opened at {index}")


def enclosing_braces(src: str, start: int, end: int, target: int) -> list[int]:
    """Offsets of the ``{`` between ``start`` and ``end`` that enclose ``target``, outermost first."""
    braces: list[int] = []
    j = start
    while j < min(end, target):
        after = _skip_token(src, j)
        if after is not None:
            j = after
        elif src[j] in OPENERS:
            close = skip_balanced(src, j)
            if close <= target:
                j = close
                continue
            if src[j] == "{":
                braces.append(j)
            j += 1
        else:
            j += 1
    return braces


@dataclass(frozen=True)
class Expression:
    """An expression read from the source: its text and where it starts and ends."""

    text: str
    start: int
    end: int


def read_expression(src: str, start: int, max_length: int = MAX_EXPRESSION_LENGTH) -> Expression | None:
    """Read one expression starting at ``start`` (for example a function argument).

    Stops at a top-level ``,``, ``;`` or closing bracket. Returns ``None`` if the code
    cannot be read safely or the expression is longer than ``max_length``.
    """
    j = start
    try:
        while j < len(src):
            if j - start > max_length:
                return None
            after = _skip_token(src, j)
            if after is not None:
                j = after
                continue
            char = src[j]
            if char in OPENERS:
                j = skip_balanced(src, j)
                continue
            if char in ",;" or char in CLOSERS:
                break
            j += 1
        else:
            return None
    except ScanError:
        return None
    text = src[start:j]
    stripped_start = start + (len(text) - len(text.lstrip()))
    return Expression(text=text.strip(), start=stripped_start, end=j)


def split_top_level(expression: str, separator: str) -> list[str] | None:
    """Split ``expression`` at top-level ``separator`` characters (``"+"`` or ``","``).

    For ``"+"``, ``++`` and ``+=`` are not separators. Returns ``None`` if the expression cannot be read.
    """
    parts: list[str] = []
    current_start = 0
    j = 0
    try:
        while j < len(expression):
            after = _skip_token(expression, j)
            if after is not None:
                j = after
                continue
            char = expression[j]
            if char in OPENERS:
                j = skip_balanced(expression, j)
                continue
            if char == separator and not _is_compound_plus(expression, j, separator):
                parts.append(expression[current_start:j].strip())
                current_start = j + 1
            j += 1
    except ScanError:
        return None
    parts.append(expression[current_start:].strip())
    return parts


def _is_compound_plus(expression: str, index: int, separator: str) -> bool:
    if separator != "+":
        return False
    before = expression[index - 1] if index > 0 else ""
    after = expression[index + 1] if index + 1 < len(expression) else ""
    return before == "+" or after in "+="


@dataclass(frozen=True)
class TemplatePart:
    """A piece of a template literal: static ``text`` or an ``expression`` inside ``${...}``."""

    kind: str  # "text" or "expression"
    value: str


def parse_template(literal: str) -> list[TemplatePart] | None:
    """Split a complete template literal (with its backticks) into text and ``${...}`` parts."""
    if len(literal) < 2 or literal[0] != "`" or literal[-1] != "`":
        return None
    parts: list[TemplatePart] = []
    text: list[str] = []
    j = 1
    end = len(literal) - 1
    try:
        while j < end:
            char = literal[j]
            if char == "\\" and j + 1 < end:
                text.append(_unescape(literal[j + 1]))
                j += 2
            elif char == "$" and literal.startswith("{", j + 1):
                close = skip_balanced(literal, j + 1)
                if text:
                    parts.append(TemplatePart("text", "".join(text)))
                    text = []
                parts.append(TemplatePart("expression", literal[j + 2 : close - 1].strip()))
                j = close
            else:
                text.append(char)
                j += 1
    except ScanError:
        return None
    if text:
        parts.append(TemplatePart("text", "".join(text)))
    return parts


def string_value(literal: str) -> str | None:
    """Value of a ``'...'`` or ``"..."`` literal, or of a template literal without ``${...}``."""
    if len(literal) < 2 or literal[0] != literal[-1] or literal[0] not in "'\"`":
        return None
    if literal[0] == "`":
        parts = parse_template(literal)
        if parts is None or any(part.kind == "expression" for part in parts):
            return None
        return "".join(part.value for part in parts)
    body = literal[1:-1]
    return re.sub(r"\\(.)", lambda match: _unescape(match.group(1)), body)


def _unescape(char: str) -> str:
    return {"n": "\n", "t": "\t", "r": "\r"}.get(char, char)


class LineIndex:
    """Turns a character offset into a 1-based line and column."""

    def __init__(self, src: str) -> None:
        self._line_starts = [0] + [match.end() for match in re.finditer("\n", src)]

    def position(self, offset: int) -> tuple[int, int]:
        line = bisect_right(self._line_starts, offset)
        column = offset - self._line_starts[line - 1] + 1
        return line, column
