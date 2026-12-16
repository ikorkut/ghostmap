"""Tests for response fingerprints and their comparison (D7). Synthetic bodies only."""

import json

import pytest

from ghostmap.fingerprint import closest, compare, fingerprint, normalize_body
from ghostmap.models import Fingerprint, JsonShape

HTML = "text/html; charset=utf-8"
JSON = "application/json; charset=utf-8"


def html_page(text: str, path: str = "/x", status: int = 200) -> Fingerprint:
    return fingerprint(status, HTML, text.encode(), path)


def json_body(data: object, path: str = "/x", status: int = 200) -> Fingerprint:
    return fingerprint(status, JSON, json.dumps(data).encode(), path)


# --- match levels


def test_identical_responses_are_exact() -> None:
    assert compare(html_page("<p>same</p>"), html_page("<p>same</p>", path="/y")) == "exact"


def test_own_path_time_and_uuid_do_not_matter() -> None:
    template = "Unexpected path: {} at {} id {}"
    one = html_page(template.format("/rest/a", "2026-12-16T10:00:00.123Z", "123e4567-e89b-12d3-a456-426614174000"), "/rest/a")
    two = html_page(template.format("/rest/bcd", "2026-12-16T10:00:07Z", "00000000-e89b-12d3-a456-426614174999"), "/rest/bcd")
    assert compare(one, two) == "normalized"


def test_other_numbers_are_not_hidden() -> None:
    assert compare(json_body({"total": 1}), json_body({"total": 2})) == "similar"
    assert compare(html_page("<p>1</p>"), html_page("<p>2</p>")) == "different"


@pytest.mark.parametrize(
    "other",
    [fingerprint(404, HTML, b"same", "/x"), fingerprint(200, JSON, b"same", "/x")],
)
def test_status_and_content_type_must_be_equal(other: Fingerprint) -> None:
    assert compare(fingerprint(200, HTML, b"same", "/x"), other) == "different"


def test_content_type_parameters_do_not_matter() -> None:
    assert compare(fingerprint(200, "Text/HTML", b"a", "/x"), fingerprint(200, HTML, b"a", "/x")) == "exact"


def page(size: int, title: str = "Shop") -> Fingerprint:
    start = f"<title>{title}</title>"
    return html_page(start + "x" * (size - len(start)))


def test_similar_needs_the_same_title_and_at_most_five_percent_size_difference() -> None:
    assert compare(page(1000), page(950)) == "similar"
    assert compare(page(1000), page(949)) == "different"
    assert compare(page(1000), page(1001, title="Other")) == "different"


def test_similar_json_needs_the_same_field_names() -> None:
    assert compare(json_body({"a": 1}), json_body({"a": 2})) == "similar"
    assert compare(json_body({"a": 1}), json_body({"b": 1})) == "different"


def test_binary_bodies_that_are_not_text_stay_different() -> None:
    one, two = fingerprint(200, "image/png", b"\xff\xfe", "/x"), fingerprint(200, "image/png", b"\xfe\xff", "/x")
    assert compare(one, two) == "different"


def test_root_path_is_not_replaced() -> None:
    assert normalize_body(b"<a href='/x'></a>", "/") == b"<a href='/x'></a>"


def test_path_with_query_is_replaced_also_when_escaped() -> None:
    assert normalize_body(b"no /a?x=1&amp;y=2 or /a?x=1&y=2", "/a?x=1&y=2") == b"no <path> or <path>"


def test_closest_prefers_the_best_level_then_the_first_label() -> None:
    target = html_page("<p>same</p>")
    references = [("far", html_page("<p>no</p>")), ("first", target), ("second", target)]
    match = closest(target, references)
    assert match is not None and (match.level, match.reference) == ("exact", "first")
    assert closest(target, []) is None


def test_no_reference_is_named_when_nothing_is_close() -> None:
    match = closest(html_page("<p>a</p>"), [("/api canary 1", html_page("<p>b</p>"))])
    assert match is not None and match.model_dump() == {"level": "different", "reference": None}


# --- JSON shape and privacy


def names(shape: JsonShape) -> list[str]:
    return [field.name for field in shape.fields]


@pytest.mark.parametrize(
    ("value", "kind", "empty"),
    [
        (None, "null", True),
        ("", "string", True),
        ([], "array", True),
        ({}, "object", True),
        (" ", "string", False),
        ("x", "string", False),
        ([None], "array", False),
        ({"b": None}, "object", False),
        (0, "number", False),  # zero and false are values, not missing data
        (0.0, "number", False),
        (1.5, "number", False),
        (False, "boolean", False),
    ],
)
def test_field_type_and_emptiness(value: object, kind: str, empty: bool) -> None:
    shape = json_body({"a": value}).json_shape
    assert shape is not None
    assert shape.fields[0].model_dump() == {"name": "a", "types": [kind], "empty": empty}


def test_field_is_empty_only_if_it_is_empty_in_every_record() -> None:
    shape = json_body([{"a": None, "b": None}, {"a": "x", "b": ""}]).json_shape
    assert shape is not None
    assert [field.model_dump() for field in shape.fields] == [
        {"name": "[].a", "types": ["null", "string"], "empty": False},
        {"name": "[].b", "types": ["null", "string"], "empty": True},
    ]


def test_order_of_records_does_not_change_emptiness() -> None:
    for data in ([{"a": "x"}, {"a": None}], [{"a": None}, {"a": "x"}]):
        shape = json_body(data).json_shape
        assert shape is not None and shape.fields[0].empty is False


def test_shape_does_not_depend_on_values_or_their_length() -> None:
    short = json_body({"password": "a", "roles": [1], "n": 1}).json_shape
    long = json_body({"password": "b" * 60, "roles": [1, 2, 3], "n": 10**9}).json_shape
    assert short is not None and long is not None
    assert short.fields == long.fields


def test_types_do_not_change_the_similar_level() -> None:
    assert compare(json_body({"a": None, "b": "x" * 100}), json_body({"a": "y", "b": "x" * 100})) == "similar"


def test_json_shape_has_names_and_count_but_no_values() -> None:
    shape = json_body({"status": "success", "data": [{"id": 1, "name": "secret-value"}, {"id": 2, "extra": {"deep": 1}}]}).json_shape
    assert shape is not None
    assert names(shape) == ["data", "data[].extra", "data[].extra.deep", "data[].id", "data[].name", "status"]
    assert shape.record_count == 2
    assert "secret-value" not in shape.model_dump_json()


@pytest.mark.parametrize(
    ("data", "count"), [([1, 2, 3], 3), ({"a": [], "b": 1}, 0), ({"a": [1], "b": [2]}, None), ({"a": 1}, None), ("text", None)]
)
def test_record_count(data: object, count: int | None) -> None:
    shape = json_body(data).json_shape
    assert shape is not None and shape.record_count == count


def test_personal_data_in_names_and_titles_is_masked() -> None:
    shape = json_body({"user@example.com": 1}).json_shape
    assert shape is not None and names(shape) == ["<email>"]
    assert html_page("<title>Hi user@example.com</title>").title == "Hi <email>"


@pytest.mark.parametrize(
    ("deepest", "truncated"),
    [(1, False), ({}, False), ([1], False), ({"e": 1}, True), ([[{"e": 1}]], True)],
)
def test_fields_that_are_too_deep_are_reported_as_missing(deepest: object, truncated: bool) -> None:
    shape = json_body({"a": [{"b": {"c": {"d": deepest}}}], "z": 1}).json_shape
    assert shape is not None
    assert names(shape) == ["a", "a[].b", "a[].b.c", "a[].b.c.d", "z"]
    assert shape.fields_truncated is truncated


def test_many_fields_are_cut() -> None:
    shape = json_body({f"f{i:04}": 1 for i in range(250)}).json_shape
    assert shape is not None and (len(shape.fields), shape.fields_truncated) == (200, True)


@pytest.mark.parametrize("body", [b"{broken", b"", b"\xff\xff", b"[" * 100_000])
def test_invalid_json_has_no_shape(body: bytes) -> None:
    assert fingerprint(200, JSON, body, "/x").json_shape is None
