"""Tests for the disclosure checks (D22). Only synthetic responses; nothing is sent."""

import json

import pytest

from ghostmap.checks import run_checks
from ghostmap.checks.base import Response
from ghostmap.checks.disclosure import PUBLIC_FIELDS, SENSITIVE_FIELDS, is_sensitive, last_part, words_of
from ghostmap.models import CheckResult


def answer(target: str = "/rest/a", *headers: tuple[str, str], status: int = 200, **other) -> Response:
    return Response(target, "E-" + target, status, [("Content-Type", "application/json"), *headers], **other)


def only(check_id: str, *responses: Response) -> CheckResult:
    (result,) = [r for r in run_checks(list(responses)) if r.check_id == "disclosure." + check_id]
    return result


# --- sensitive fields


def test_list_of_sensitive_fields() -> None:
    assert SENSITIVE_FIELDS == {
        "password", "password hash", "hash", "salt", "secret", "totp secret", "token", "deluxe token", "jwt", "session",
        "api key", "private key", "mnemonic", "seed", "card num", "cvv", "email", "login ip", "security answer",
        "lastloginip", "passwd", "pwd",
    }  # fmt: skip
    assert PUBLIC_FIELDS == {"privacy contact email"}


@pytest.mark.parametrize(
    ("name", "sensitive"),
    [("passwd", True), ("PASSWD", True), ("data[].User.passwd", True), ("pwd", True), ("userPwd", True), ("PWD", True),
     ("user_pwd", True), ("pwdx", False), ("pwdHint", False), ("passwdHint", False), ("pwd.length", False)],
)  # fmt: skip
def test_passwd_and_pwd_are_password_fields(name: str, sensitive: bool) -> None:
    assert is_sensitive(name) is sensitive


def test_last_part() -> None:
    assert [last_part(n) for n in ("data[].User.Password", "TOKEN", "a.hash[]")] == ["Password", "TOKEN", "hash"]


@pytest.mark.parametrize(
    ("name", "words"),
    [
        ("geoStalkingMetaSecurityAnswer", ["geo", "stalking", "meta", "security", "answer"]),
        ("reset_password_token", ["reset", "password", "token"]),
        ("APIKey", ["api", "key"]),
        ("userJWT", ["user", "jwt"]),
        ("token2", ["token"]),
        ("_", []),
    ],
)
def test_words_of(name: str, words: list[str]) -> None:
    assert words_of(name) == words


@pytest.mark.parametrize(
    "name",
    [
        "deluxeToken", "totpSecret", "geoStalkingMetaSecurityAnswer", "resetPasswordToken",
        "reset_password_token", "SECURITY_ANSWER", "passwordHash", "apiKey", "api_key", "apikey", "APIKey",
        "cardNum", "cardnum", "lastLoginIp", "lastloginip", "last_login_ip", "userEmail", "contactEmail",
        "config.memories[].geoStalkingVisualSecurityAnswer",
    ],
)  # fmt: skip
def test_sensitive_names(name: str) -> None:
    assert is_sensitive(name)


@pytest.mark.parametrize(
    "name",
    [
        "passwordPolicy", "challengeKey", "privacyContactEmail", "config.application.privacyContactEmail",
        "key", "answer", "securityQuestion", "answerSecurity", "login", "shippingIp", "cardNumbering", "", "_",
    ],
)  # fmt: skip
def test_names_that_are_not_sensitive(name: str) -> None:
    assert not is_sensitive(name)


@pytest.mark.parametrize("name", ["password", "data[].User.PassWord", "[].totpSecret", "a.privateKey"])
def test_sensitive_name_is_an_issue(name: str) -> None:
    result = only("sensitive_fields", answer(json_fields={"id": False, name: False}))
    assert result.outcome == "issue" and f"filled: {name}" in result.context


@pytest.mark.parametrize("name", ["passwordHint", "password.length", "monkey", "User", "emailVerified"])
def test_other_names_are_a_pass(name: str) -> None:
    assert only("sensitive_fields", answer(json_fields={name: False})).outcome == "pass"


def test_filled_empty_and_unknown_are_named_separately() -> None:
    result = only("sensitive_fields", answer(json_fields={"email": False, "token": True, "hash": None}))
    assert result.context[1:4] == ["filled: email", "empty in every record: token", "filled or empty is not known: hash"]
    assert result.context[4:] == [
        "email: filled (not_recorded)", "token: empty", "hash: filled or empty is not known"
    ]  # fmt: skip


def test_a_row_for_every_sensitive_field_with_its_shapes() -> None:
    response = answer(
        json_fields={"data[].password": False, "data[].email": False, "data[].totpSecret": True, "data[].role": False},
        json_shapes={"data[].password": ("hex_hash_md5_like",), "data[].email": ()},
    )
    rows = [m for m in only("sensitive_fields", response).notes if m.key.startswith("note.field_row")]
    assert [(m.key.rsplit(".", 1)[1], m.params) for m in rows] == [
        ("filled", {"field": "data[].password", "shapes": ["hex_hash_md5_like"]}),
        ("filled", {"field": "data[].email", "shapes": ["no_text_value"]}),
        ("empty", {"field": "data[].totpSecret"}),
    ]


def test_missing_fields_are_inconclusive_and_not_a_pass() -> None:
    cut = answer(json_fields={"id": False}, fields_complete=False)
    assert only("sensitive_fields", cut).outcome == "inconclusive"
    assert only("cache_control", cut).outcome == "inconclusive"
    found = answer(json_fields={"email": False}, fields_complete=False)
    assert only("sensitive_fields", found).outcome == "issue"


# --- cache rule


@pytest.mark.parametrize(
    ("value", "outcome"),
    [
        (None, "issue"),
        ("no-store", "pass"),
        ("No-Store, max-age=0", "pass"),
        ("private, no-cache", "pass"),
        ("private", "issue"),
        ("no-cache", "issue"),
        ('private, no-cache="Set-Cookie"', "issue"),
        ("public, max-age=60", "issue"),
    ],
)
def test_cache_rule(value: str | None, outcome: str) -> None:
    headers = [("Cache-Control", value)] if value else []
    assert only("cache_control", answer("/rest/a", *headers, json_fields={"email": False})).outcome == outcome


def test_cache_rule_is_only_for_sensitive_responses() -> None:
    assert only("cache_control", answer(json_fields={"id": False})).outcome == "not_applicable"


# --- challenge answer


@pytest.mark.parametrize(
    ("fields", "status", "outcome"),
    [
        ({"captcha": False, "answer": False}, 200, "issue"),
        ({"captcha": False, "answer": None}, 200, "issue"),
        ({"captcha": False, "answer": True}, 200, "pass"),
        ({"captcha": False}, 200, "pass"),
        (None, 200, "inconclusive"),
        ({"answer": False}, 401, "inconclusive"),
    ],
)
def test_challenge_answer(fields: dict | None, status: int, outcome: str) -> None:
    for path in ("/rest/captcha/", "/rest/image-captcha/?a=b"):
        assert only("challenge_answer", answer(path, status=status, json_fields=fields)).outcome == outcome


def test_challenge_answer_is_only_for_captcha_paths() -> None:
    result = only("challenge_answer", answer("/api/questions?x=/captcha/", json_fields={"answer": False}))
    assert (result.outcome, result.affected) == ("inconclusive", [])


# --- versions and server software


@pytest.mark.parametrize(
    ("name", "outcome"), [("version", "issue"), ("Version", "issue"), ("data[].version", "pass"), ("versions", "pass")]
)
def test_version_field(name: str, outcome: str) -> None:
    assert only("version_field", answer(json_fields={name: False})).outcome == outcome


def test_version_field_with_missing_fields() -> None:
    cut = {"fields_complete": False}
    assert only("version_field", answer(json_fields={"a": False}, **cut)).outcome == "inconclusive"
    assert only("version_field", answer(json_fields={"version": False}, **cut)).outcome == "issue"


def test_server_header() -> None:
    assert only("server_header", answer()).outcome == "pass"
    named = only("server_header", answer("/a", ("X-Powered-By", "Express")))
    assert named.outcome == "issue" and "without a version" in named.summary
    numbered = only("server_header", answer("/a", ("Server", "marker/1.2")))
    assert "with a version" in numbered.summary and "marker" not in str(numbered)


# --- error pages


def error(body: str | None, target: str = "/rest/x", **other) -> Response:
    return Response(target, "E-" + target, 500, [], body=None if body is None else body.encode(), **other)


JS_TRACE = "<li> &nbsp; &nbsp;at Layer.f (/srv/secretpath/a.js:95:5)</li><li> &nbsp;at /srv/secretpath/b.js:1:2</li>"
JAVA_TRACE = "at com.a.B.run(B.java:12)\n\tat com.a.C.<init>(C.java:3)"
PYTHON_TRACE = 'File "/srv/a.py", line 1, in f\n x\nFile "/srv/b.py", line 2, in g'


@pytest.mark.parametrize(
    ("body", "kind"),
    [
        (JS_TRACE, "JavaScript"),
        (JAVA_TRACE, "Java"),
        (PYTHON_TRACE, "Python"),
        (PYTHON_TRACE.replace('"', "&quot;"), "Python"),  # escaped in an HTML page
    ],
)
def test_stack_trace_is_found_but_its_text_is_not_reported(body: str, kind: str) -> None:
    result = only("stack_trace", error(body))
    assert result.outcome == "issue" and kind in result.summary
    assert "srv" not in str(result) and "com.a" not in str(result)


@pytest.mark.parametrize("body", ["", "Not found", "look at /help/page:1:2 please", "at 10:30:15 and at 11:30:15"])
def test_normal_error_text_is_not_a_stack_trace(body: str) -> None:
    assert only("stack_trace", error(body)).outcome == "pass"


def test_canary_error_page_counts_and_its_copies_do_not() -> None:
    canary = error(JS_TRACE, "/rest/canary", role="canary")
    copy = error(JS_TRACE, "/rest/copy", is_default=True)
    assert only("stack_trace", canary, copy).affected == ["/rest/canary"]
    assert only("server_header", canary).affected == []  # canaries are used for error pages only


def test_successful_pages_are_not_searched_for_stack_traces() -> None:
    page = Response("/docs", "E-1", 200, [], body=JS_TRACE.encode())
    assert only("stack_trace", page).affected == []


def test_missing_body_is_inconclusive() -> None:
    assert only("stack_trace", error(None)).outcome == "inconclusive"
    assert only("framework_version", error(None)).outcome == "inconclusive"


@pytest.mark.parametrize(
    ("body", "outcome"),
    [("<h1>Shop (Express ^4.21.0)</h1>", "issue"), ("nginx/1.25.3", "issue"), ("American Express 2025", "pass")],
)
def test_framework_version(body: str, outcome: str) -> None:
    result = only("framework_version", error(body))
    assert result.outcome == outcome and "4.21" not in str(result)


# --- source map

MAP = json.dumps({"version": 3, "sources": ["a.ts"], "mappings": "AAAA"}).encode()


@pytest.mark.parametrize(
    ("status", "other", "outcome"),
    [
        (200, {"is_default": True}, "pass"),
        (404, {}, "pass"),
        (200, {"body": MAP}, "issue"),
        (200, {"json_fields": {"mappings": False, "sources": False}}, "issue"),
        (200, {"body": b"something else"}, "inconclusive"),
        (500, {"body": b""}, "inconclusive"),
    ],
)
def test_source_map(status: int, other: dict, outcome: str) -> None:
    result = only("source_map", Response("/main.js.map", "E-1", status, [], role="source_map", **other))
    assert (result.outcome, result.affected) == (outcome, ["/main.js.map"])


def test_source_map_rule_is_only_for_the_source_map_request() -> None:
    assert only("source_map", Response("/other", "E-1", 200, [], body=MAP)).affected == []
