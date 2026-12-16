"""Tests for ghostmap.redaction (decision D10, CLAUDE.md rule 6)."""

import pytest

from ghostmap.redaction import looks_like_secret, mask_headers, mask_text

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"


@pytest.mark.parametrize(
    ("value", "name"),
    [
        (JWT, None),
        ("prefix-" + JWT, "x"),
        ("0123456789abcdef0123456789ABCDEF", None),  # 32 hex
        ("12345678901234567890123456789012", None),  # 32 hex digits: only the hex rule matches
        ("a1b2c3d4e5f6g7h8i9j0k1l2", None),  # 24 letters + digits
        ("short", "token"),
        ("anything", "ACCESS_TOKEN"),
        ("x", "password"),
        ("x", "apikey"),
        ("user@example.com", "email"),
    ],
)
def test_secrets(value: str, name: str | None) -> None:
    assert looks_like_secret(value, name)


@pytest.mark.parametrize(
    ("value", "name"),
    [
        ("nftMintChallenge", "key"),  # D4 example: public challenge name
        ("json", "alt"),
        ("1234567890123456789012345678901", None),  # 31 hex digits (letter+digit rule needs a letter)
        ("abcdefghijklmnopqrstuvwxyzab", None),  # 28 letters, no digit
        ("a1b2c3d4e5f6g7h8i9j0k1l", None),  # 23 chars
        ("", "q"),
    ],
)
def test_not_secrets(value: str, name: str | None) -> None:
    assert not looks_like_secret(value, name)


@pytest.mark.parametrize(
    "url",
    [
        "https://blockchain.info/address/1AbKfgvw9psQ41NbLi8kufDQTezwG8DRZm",
        "https://etherscan.io/address/0x0f933ab9fcaaa782d0279c300d73750e1311eae6",
        "http://example.org/" + JWT,
    ],
)
def test_url_values_are_not_secrets_as_a_whole(url: str) -> None:
    assert not looks_like_secret(url, "to")


def test_url_exception_also_overrides_secret_name() -> None:
    assert not looks_like_secret("https://example.org/callback", "auth")


# --- mask_text --------------------------------------------------------------------------------


def test_mask_jwt_email_and_tokens() -> None:
    text = f"h=`Bearer {JWT}`;mail=`admin@juice-sh.op`;k=`a1b2c3d4e5f6g7h8i9j0k1l2m3`"
    masked = mask_text(text)
    assert JWT not in masked
    assert "admin@juice-sh.op" not in masked
    assert "a1b2c3d4e5f6g7h8i9j0k1l2m3" not in masked
    assert "<jwt>" in masked and "<email>" in masked and "<redacted>" in masked


def test_mask_secret_parameter_values() -> None:
    assert mask_text("x?access_token=abc&alt=json") == "x?access_token=<redacted>&alt=json"
    assert mask_text("u?password=hunter2") == "u?password=<redacted>"


def test_tokens_inside_urls_are_kept() -> None:
    url = "https://blockchain.info/address/1AbKfgvw9psQ41NbLi8kufDQTezwG8DRZm"
    assert mask_text(f"href=`./redirect?to={url}`") == f"href=`./redirect?to={url}`"


def test_jwt_inside_url_is_still_masked() -> None:
    assert JWT not in mask_text(f"https://example.org/cb#{JWT}")


def test_normal_code_unchanged() -> None:
    code = "this.http.get(this.hostServer+`/rest/user/whoami`).pipe(X$2(t=>t.user))"
    assert mask_text(code) == code


# --- headers ---------------------------------------------------------------------------------


def test_cookie_value_is_masked_and_attributes_stay() -> None:
    masked = mask_headers([("set-cookie", "sid=abc123; Path=/; HttpOnly; SameSite=Lax")])
    assert masked == [("set-cookie", "sid=<redacted>; Path=/; HttpOnly; SameSite=Lax")]


def test_cookie_without_a_name_is_masked_completely() -> None:
    assert mask_headers([("Set-Cookie", "abc123; Secure")]) == [("Set-Cookie", "<redacted>; Secure")]


@pytest.mark.parametrize("name", ["Authorization", "X-Auth-Token", "x-api-key", "Cookie"])
def test_secret_headers_are_masked_completely(name: str) -> None:
    assert mask_headers([(name, "short")]) == [(name, "<redacted>")]


def test_other_headers_keep_their_value_except_personal_data() -> None:
    headers = [("x-frame-options", "SAMEORIGIN"), ("x-contact", "a@example.com")]
    assert mask_headers(headers) == [("x-frame-options", "SAMEORIGIN"), ("x-contact", "<email>")]
