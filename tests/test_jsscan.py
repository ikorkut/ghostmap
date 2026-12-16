"""Tests for ghostmap.jsscan with synthetic JavaScript."""

import pytest

from ghostmap.jsscan import (
    LineIndex,
    ScanError,
    TemplatePart,
    enclosing_braces,
    parse_template,
    read_expression,
    skip_balanced,
    split_top_level,
    string_value,
)


def read(src: str, start: int = 0) -> str | None:
    expression = read_expression(src, start)
    return None if expression is None else expression.text


# --- read_expression ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("src", "expected"),
    [
        ("a+b,c", "a+b"),
        ("this.hostServer+`/rest/user/login`,e)", "this.hostServer+`/rest/user/login`"),
        ("`${this.hostServer}/rest/basket/${t}`).pipe(x)", "`${this.hostServer}/rest/basket/${t}`"),
        ("'a,b'+\"c)d\",next", "'a,b'+\"c)d\""),
        ("`a${f(1,2)}b`;rest", "`a${f(1,2)}b`"),
        ("`outer ${`inner ${x}`} end`]", "`outer ${`inner ${x}`} end`"),
        ("f(a,[1,2],{k:3})+g)", "f(a,[1,2],{k:3})+g"),
        ("  spaced  ,x", "spaced"),
        ("a/*,*/+b,c", "a/*,*/+b"),
        ("s.replace(/[,)]/g,``),x", "s.replace(/[,)]/g,``)"),
        ("a/2,b", "a/2"),
    ],
)
def test_read_expression_stops_at_top_level(src: str, expected: str) -> None:
    assert read(src) == expected


def test_read_expression_reports_position() -> None:
    expression = read_expression("call(  x+y )", 5)
    assert expression is not None
    assert expression.text == "x+y"
    assert expression.start == 7
    assert expression.end == 11


@pytest.mark.parametrize(
    "src",
    [
        "'unterminated",
        "`unterminated ${x}",
        "f(a,b",
        "a+b",  # no terminator before end of file
        "(a]",
        "/regex unterminated",
        "/* comment",
    ],
)
def test_read_expression_returns_none_when_unreadable(src: str) -> None:
    assert read(src) is None


def test_read_expression_length_limit() -> None:
    assert read_expression("x" * 100 + ",", 0, max_length=10) is None


# --- skip_balanced --------------------------------------------------------------------------


def test_skip_balanced_ignores_brackets_in_strings_and_comments() -> None:
    src = "{a:'}',b:`${'{'}`,c:/[}]/g,/* } */d:\"}\"}tail"
    assert src[skip_balanced(src, 0) :] == "tail"


def test_skip_balanced_mismatch_raises() -> None:
    with pytest.raises(ScanError):
        skip_balanced("{a:(b}", 0)


def test_skip_balanced_requires_opener() -> None:
    with pytest.raises(ScanError):
        skip_balanced("abc", 0)


def test_regex_after_return_keyword() -> None:
    src = "{return /}/.test(x)}end"
    assert src[skip_balanced(src, 0) :] == "end"


# --- split_top_level ------------------------------------------------------------------------


def test_split_plus_respects_nesting_and_strings() -> None:
    assert split_top_level("a+`x+y`+f(b+c)+'+'", "+") == ["a", "`x+y`", "f(b+c)", "'+'"]


def test_split_plus_ignores_increment_and_compound() -> None:
    assert split_top_level("i++ +x", "+") == ["i++", "x"]
    assert split_top_level("a+=b", "+") == ["a+=b"]


def test_split_comma() -> None:
    assert split_top_level("`/a`,t,[1,2]", ",") == ["`/a`", "t", "[1,2]"]


def test_split_unreadable() -> None:
    assert split_top_level("'open+x", "+") is None


# --- parse_template / string_value -----------------------------------------------------------------


def test_parse_template() -> None:
    assert parse_template("`${this.hostServer}/rest/basket/${t}/checkout`") == [
        TemplatePart("expression", "this.hostServer"),
        TemplatePart("text", "/rest/basket/"),
        TemplatePart("expression", "t"),
        TemplatePart("text", "/checkout"),
    ]


def test_parse_template_nested_and_escaped() -> None:
    assert parse_template(r"`a\`b${`in${x}`}`") == [TemplatePart("text", "a`b"), TemplatePart("expression", "`in${x}`")]


def test_parse_template_rejects_non_template() -> None:
    assert parse_template("'x'") is None


@pytest.mark.parametrize(
    ("literal", "value"),
    [("'a\\'b'", "a'b"), ('"/rest"', "/rest"), ("`/api/x`", "/api/x"), ("`${x}`", None), ("noquote", None)],
)
def test_string_value(literal: str, value: str | None) -> None:
    assert string_value(literal) == value


def test_line_index() -> None:
    index = LineIndex("ab\ncd\n\nef")
    assert index.position(0) == (1, 1)
    assert index.position(4) == (2, 2)
    assert index.position(7) == (4, 1)


# --- enclosing_braces -----------------------------------------------------------------------


def test_enclosing_braces_skips_closed_blocks_and_strings() -> None:
    src = "a(){x}b(){`}{`;if(y){TARGET}}"
    braces = enclosing_braces(src, 0, len(src), src.index("TARGET"))
    assert braces == [src.index("{`}"), src.index("{TARGET")]


def test_enclosing_braces_is_empty_at_top_level() -> None:
    assert enclosing_braces("a(){x}TARGET", 0, 12, 6) == []
