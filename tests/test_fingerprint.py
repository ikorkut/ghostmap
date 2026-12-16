"""Tests for response fingerprints and their comparison (D7). Synthetic bodies only."""

import json

import pytest

from ghostmap.fingerprint import closest, compare, fingerprint, normalize_body
from ghostmap.models import Fingerprint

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


# --- JSON shape and privacy


def test_json_shape_has_names_and_count_but_no_values() -> None:
    shape = json_body({"status": "success", "data": [{"id": 1, "name": "secret-value"}, {"id": 2, "extra": {"deep": 1}}]}).json_shape
    assert shape is not None
    assert shape.fields == ["data", "data[].extra", "data[].extra.deep", "data[].id", "data[].name", "status"]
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
    assert shape is not None and shape.fields == ["<email>"]
    assert html_page("<title>Hi user@example.com</title>").title == "Hi <email>"


def test_many_fields_are_cut() -> None:
    shape = json_body({f"f{i:04}": 1 for i in range(250)}).json_shape
    assert shape is not None and (len(shape.fields), shape.fields_truncated) == (200, True)


@pytest.mark.parametrize("body", [b"{broken", b"", b"\xff\xff", b"[" * 100_000])
def test_invalid_json_has_no_shape(body: bytes) -> None:
    assert fingerprint(200, JSON, body, "/x").json_shape is None
