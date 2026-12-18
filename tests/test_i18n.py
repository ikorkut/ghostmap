"""Tests for the two languages (D24)."""

import re
from pathlib import Path
from typing import get_args

import pytest

from ghostmap.checks import legacy
from ghostmap.checks.legacy import with_message
from ghostmap.accuracy.reference import ReasonCode
from ghostmap.i18n.review import review_list
from ghostmap.report.accuracy_section import RESULTS
from ghostmap.shapes import SHAPE_LABELS
from ghostmap.i18n import LANGUAGES, Catalogue, TranslationError, load, placeholders
from ghostmap.models import Category, CheckResult, Message
from ghostmap.trust import _COOKIE_PROBLEMS, _PROBLEMS, _SENSITIVE_BY_PATH, _EMPTY_SENSITIVE
from ghostmap.trust_texts import IMPACT_LEVELS, REMEDIATION_PARTS, SAME_REASON

EN, TR = load("en"), load("tr")
SOURCE = Path(__file__).resolve().parents[1] / "src" / "ghostmap"
CODE = "".join(path.read_text(encoding="utf-8") for path in SOURCE.rglob("*.py"))
BUILD = (SOURCE / "report" / "build.py").read_text(encoding="utf-8")
TEMPLATE = (SOURCE / "report" / "template.html.j2").read_text(encoding="utf-8")
TERMS = (
    "CSP", "CORS", "stack trace", "source map", "framework", "Report-Only", "Content-Security-Policy", "Referrer-Policy",
    "Permissions-Policy", "X-Content-Type-Options", "X-Frame-Options", "Access-Control-Allow-Origin", "Cache-Control",
    "X-Powered-By", "HttpOnly", "SameSite", "nosniff", "frame-ancestors", "credentials", "XSS", "HTTPS", "JSON", "captcha",
)  # fmt: skip


def small_catalogue(**messages: str) -> Catalogue:
    return Catalogue("en", "test", {key.replace("__", "."): text for key, text in messages.items()})


def test_both_languages_have_the_same_keys() -> None:
    assert set(EN.messages) == set(TR.messages)


def test_both_languages_use_the_same_parameters_and_no_text_is_empty() -> None:
    for key, text in EN.messages.items():
        assert text.strip() and TR.messages[key].strip(), key
        assert placeholders(text) == placeholders(TR.messages[key]), key


def test_code_in_backticks_is_not_translated() -> None:
    for key, text in EN.messages.items():
        if not key.startswith("ui."):  # word order may repeat or drop a term in other texts, code must stay
            assert set(re.findall(r"`[^`]+`", text)) == set(re.findall(r"`[^`]+`", TR.messages[key])), key


def test_technical_terms_stay_in_turkish() -> None:
    for key, text in EN.messages.items():
        for term in TERMS:
            if re.search(rf"\b{re.escape(term)}\b", text, re.IGNORECASE):
                assert term.lower() in TR.messages[key].lower(), (key, term)


def test_no_suffix_is_attached_to_a_parameter_in_turkish() -> None:
    """A suffix such as {path}'ta would be wrong for most values."""
    for key, text in TR.messages.items():
        assert not re.search(r"\}['’\w]", text), key


def used_keys() -> set[str]:
    """Keys written in the code, and keys that are built from a table."""
    keys = set(re.findall(r'"((?:check|note|confidence|rationale|status|norule|contribution|ui|finding)\.[a-z0-9_.]+)"', CODE))
    keys = {key for key in keys if not key.endswith(".")}  # prefixes, for example the groups of the review list
    keys |= {f"check.csp.{name}_{state}" for name in ("script", "object", "base") for state in ("unrestricted", "weak")}
    keys |= {f"check.cors.{key}" for key in re.findall(r'fact\("(?:issue|inconclusive)", "([a-z_]+)"', CODE)}
    keys |= {f"check.cookies.{key}" for key in re.findall(r'fact\("[a-z]+", "(?:issue|pass)", "([a-z_]+)"', CODE)}
    keys |= {"check.cookies.samesite_lax", "check.cookies.samesite_strict", "status.only_medium", "status.only_low"}
    problems = [problem for problem, _ in [*_PROBLEMS.values(), *(p for both in _COOKIE_PROBLEMS.values() for p in both)]]
    for problem in [*problems, *_SENSITIVE_BY_PATH.values(), _EMPTY_SENSITIVE]:
        keys |= {f"finding.{problem.name}.title", f"finding.{problem.name}.description"}
    keys |= {f"impact.{rule}" for rule in {*IMPACT_LEVELS, "T-IMP-12", "T-IMP-41"} - set(SAME_REASON)}
    keys |= {f"remediation.{rule}.{part}" for rule, parts in REMEDIATION_PARTS.items() for part in parts if part != "code"}
    return keys | report_keys()


def report_keys() -> set[str]:
    keys = set(re.findall(r't\("(ui\.[a-z_.]*[a-z_])"', TEMPLATE))
    beginnings = set(re.findall(r't\("(ui\.[a-z_.]*\.)" ~', TEMPLATE))
    levels = ("high", "medium", "low")
    values = {
        "ui.kind.": ("trial", "official"),
        "ui.impact.": levels,
        "ui.confidence.": (*levels, "inconclusive"),
        "ui.why.": ("confidence", "impact", "status"),
        "ui.fix.": ("note", "warning", "example_general", "limit"),
        "ui.checks.": ("passed", "inconclusive"),
        "ui.category.": get_args(Category),
        "ui.reason.": [k.removeprefix("ui.reason.") for k in EN.messages if k.startswith("ui.reason.")],  # test_report.py
        "ui.ghost.claim.": ("source_map", "default_response"),
        "ui.accuracy.": ("in_scope_heading", "first_step_heading"),
        "ui.accuracy.label.": ("development", "official"),
        "ui.accuracy.result.": RESULTS,
        "ui.accuracy.first_step.": ("shown", "not_shown"),
        "ui.accuracy.naive.": ("naive_judging", "naive_context"),
        "ui.field.": ("empty", "unknown"),
        "ui.listing.": ("sensitive_looking", "plain"),
        "ui.shape.": tuple(f"{label}.text" for label in (*SHAPE_LABELS, "not_recorded", "no_text_value")),
        "ui.accuracy.reason.": get_args(ReasonCode),
        "ui.accuracy.verdict.": ("real", "false_alarm", "pending"),
    }
    assert beginnings == set(values)
    keys |= {beginning + value for beginning, found in values.items() for value in found}
    limits = re.findall(r'say\("([a-z_]+)"\)|^        "([a-z_]+)": (?:sum|len|scripts_skipped)', BUILD, re.MULTILINE)
    return keys | {f"ui.limit.{first or second}" for first, second in limits}


REVIEW = SOURCE.parents[1] / "docs" / "turkce-metinler.md"


def test_the_review_list_is_up_to_date() -> None:
    """docs/turkce-metinler.md shows every text in both languages (``python -m ghostmap.i18n.review``)."""
    assert REVIEW.read_text(encoding="utf-8") == review_list()


def test_every_key_in_the_code_has_a_text_and_every_text_is_used() -> None:
    available = {re.sub(r"\.(one|other)$", "", key) for key in EN.messages}
    assert used_keys() - available == set()
    assert available - used_keys() == set()


def test_turkish_texts_are_marked_until_they_are_reviewed() -> None:
    assert TR.status == "drafted by AI, reviewed by İdil"


# --- formatting


def test_values_and_text_are_kept_apart() -> None:
    texts = small_catalogue(a="Fields: {fields}. {count} in total.")
    message = Message(key="a", params={"fields": ["x", "y"], "count": 2})
    assert texts.parts(message) == [
        ("text", "Fields: "), ("value", "x, y"), ("text", ". "), ("value", "2"), ("text", " in total."),
    ]  # fmt: skip
    assert texts.text(message) == "Fields: x, y. 2 in total."


def test_braces_in_a_value_are_not_replaced() -> None:
    texts = small_catalogue(a="{name} {other}")
    assert texts.text(Message(key="a", params={"name": "{other}", "other": "z"})) == "{other} z"


@pytest.mark.parametrize(("count", "text"), [(0, "0 findings"), (1, "1 finding"), (2, "2 findings")])
def test_singular_and_plural(count: int, text: str) -> None:
    texts = small_catalogue(n__one="{count} finding", n__other="{count} findings")
    assert texts.text(Message(key="n", params={"count": count})) == text


@pytest.mark.parametrize(
    "message",
    [
        Message(key="missing"),
        Message(key="empty"),
        Message(key="a"),
        Message(key="a", params={"name": "x", "more": "y"}),
        Message(key="a", params={"wrong": "x"}),
    ],
)
def test_a_missing_text_or_parameter_is_an_error(message: Message) -> None:
    with pytest.raises(TranslationError):
        small_catalogue(a="{name}", empty="").text(message)


# --- evidence from before D24


def old(summary: str, context: list[str] | None = None) -> CheckResult:
    return CheckResult(check_id="a", outcome="issue", summary=summary, context=context or [])


def test_old_sentences_get_their_keys() -> None:
    found = with_message(old("any origin may read the response", ["filled: a, b"]))
    assert (found.message, found.notes) == (
        Message(key="check.cors.any_origin"),
        [Message(key="note.fields_filled", params={"fields": ["a", "b"]})],
    )


def test_unknown_old_sentences_are_never_guessed() -> None:
    with pytest.raises(ValueError, match="unknown text"):
        with_message(old("any origin may read the response!"))
    with pytest.raises(ValueError, match="unknown text"):
        with_message(old("any origin may read the response", ["something"]))


def test_a_result_with_a_key_is_not_changed() -> None:
    given = old("whatever").model_copy(update={"message": Message(key="check.cors.null")})
    assert with_message(given) is given


def test_every_key_of_the_old_table_has_a_text() -> None:
    keys = {*legacy._SUMMARIES.values(), *legacy._NOTES.values(), *legacy._FIELD_NOTES.values()}
    for language in LANGUAGES:
        assert keys <= set(load(language).messages)
