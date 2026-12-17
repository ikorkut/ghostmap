"""Shape labels (D32): the right label, and never a value or its length in any output."""

import hashlib
import json
from pathlib import Path

import pytest
import respx

from ghostmap.cli import run_scan
from ghostmap.fingerprint import fingerprint
from ghostmap.models import JsonField
from ghostmap.report import build_report, write_built
from ghostmap.shapes import SHAPE_LABELS, shape_label

MD5 = hashlib.md5(b"shape-test").hexdigest()
SHA1 = hashlib.sha1(b"shape-test").hexdigest()
SHA256 = hashlib.sha256(b"shape-test").hexdigest()
BCRYPT = "$2b$12$" + "Q" * 53
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzaGFwZSJ9.c2hhcGVzaWduYXR1cmU"
UUID = "0f8fad5b-d9cb-469f-a165-70867728950e"


@pytest.mark.parametrize(
    ("value", "label"),
    [
        ("shape.person@example.org", "email"), (MD5, "hex_hash_md5_like"), (MD5.upper(), "hex_hash_md5_like"),
        (SHA1, "hex_hash_sha1_like"), (SHA256, "hex_hash_sha256_like"), (BCRYPT, "bcrypt_like"), (JWT, "jwt"),
        (UUID, "uuid"), ("https://shape.example/x", "url"), (42, "number"), (4.5, "number"), ("-17", "number"),
        ("plain words", "other"),
        # near misses
        (MD5[:31], "other"), (MD5 + "a", "other"), (MD5[:-1] + "g", "other"), ("$2x$12$" + "Q" * 53, "other"),
        ("$2b$12$" + "Q" * 52, "other"), ("abc.def.ghi", "other"), ("eyJ.x", "other"), ("a@b", "other"), ("a@b.c", "other"),
        ("ftp://shape.example", "other"), ("1.2.3", "other"),
    ],
)  # fmt: skip
def test_every_label_is_chosen_correctly(value, label: str) -> None:
    assert shape_label(value) == label


@pytest.mark.parametrize("value", [None, "", True, False, [], {}, ["x"], {"a": 1}])
def test_values_without_a_shape(value) -> None:
    assert shape_label(value) is None


def test_the_label_list_is_fixed() -> None:
    assert SHAPE_LABELS == (
        "email", "hex_hash_md5_like", "hex_hash_sha1_like", "hex_hash_sha256_like", "bcrypt_like", "jwt", "uuid", "url",
        "number", "other",
    )  # fmt: skip


def test_a_json_field_has_no_length_and_no_value() -> None:
    assert set(JsonField.model_fields) == {"name", "types", "empty", "shapes"}


def shape_of(body: dict | list) -> dict[str, JsonField]:
    found = fingerprint(200, "application/json", json.dumps(body).encode(), "/rest/x")
    return {f.name: f for f in found.json_shape.fields}


def test_labels_only_for_filled_sensitive_fields_as_a_set() -> None:
    body = {"data": [
        {"password": MD5, "email": "a.person@example.org", "id": 1, "totpSecret": "", "name": "x"},
        {"password": MD5, "email": "b.person@example.org", "id": 2, "totpSecret": "", "name": "y"},
        {"password": BCRYPT, "email": "c.person@example.org", "id": 3, "totpSecret": "", "name": "z"},
    ]}  # fmt: skip
    fields = shape_of(body)
    assert fields["data[].password"].shapes == ["bcrypt_like", "hex_hash_md5_like"]  # no counts
    assert fields["data[].email"].shapes == ["email"]
    assert fields["data[].totpSecret"].shapes is None  # empty
    assert fields["data[].id"].shapes is None and fields["data[].name"].shapes is None  # not sensitive
    assert "shapes" not in fields["data[].id"].model_dump()


def test_only_values_of_sensitive_fields_are_examined(monkeypatch: pytest.MonkeyPatch) -> None:
    from ghostmap import fingerprint as module

    seen = []
    monkeypatch.setattr(module, "shape_label", lambda value: seen.append(value) or "other")
    shape_of({"data": [{"password": "p1", "name": "n1", "id": 5, "token": ""}]})
    assert seen == ["p1"]  # not the name, not the id, not the empty token


# --- end to end: no value and no length in any file

BASE = "http://127.0.0.1:3000"
VALUES = {"password": MD5, "email": "shape.person@example.org", "token": JWT, "secret": SHA256, "key": UUID}


@pytest.fixture
def scanned(tmp_path: Path) -> Path:
    script = b"this.http.get(`/rest/users`);"
    policy = {
        "approved_by": "Tester", "approved_on": "2026-01-01",
        "files": [{"url": BASE + "/main.js", "sha256": hashlib.sha256(script).hexdigest()}],
        "requests": [{"request": "/rest/users", "reason": "test"}],
    }  # fmt: skip
    (tmp_path / "policy").mkdir()
    (tmp_path / "policy" / "approved_probes.json").write_text(json.dumps(policy))
    body = {"data": [{"password": VALUES["password"], "email": VALUES["email"], "deluxeToken": VALUES["token"],
                      "totpSecret": VALUES["secret"], "id": 7}]}  # fmt: skip
    from ghostmap.http import GhostMapClient
    from ghostmap.scope import RateLimiter, RequestBudget, ScopeGuard

    client = GhostMapClient(guard=ScopeGuard(budget=RequestBudget(150), rate_limiter=RateLimiter(delay=0)))
    with respx.mock(assert_all_called=False) as router:
        router.get(BASE + "/").respond(200, headers={"Content-Type": "text/html"}, content=b'<script src="main.js"></script>')
        router.get(BASE + "/main.js").respond(200, headers={"Content-Type": "text/javascript"}, content=script)
        router.get(BASE + "/rest/users").respond(200, json=body)
        router.route(host="127.0.0.1", port=3000).respond(404, text="nothing here")
        folder = run_scan("trial", root=tmp_path, client=client).folder
    write_built(build_report(folder), tmp_path / "reports", ["en", "tr"])
    return tmp_path


def every_output(root: Path) -> dict[str, str]:
    files = [*(root / "evidence").rglob("*"), *(root / "reports").rglob("*")]
    return {str(p): p.read_text(encoding="utf-8") for p in files if p.is_file()}


def test_no_value_in_any_output(scanned: Path) -> None:
    outputs = every_output(scanned)
    assert any(name.endswith("report.en.html") for name in outputs)
    for name, text in outputs.items():
        for value in VALUES.values():
            assert value not in text, name
            assert value.split("@")[0] not in text, name  # not even a part of it


def test_no_length_of_a_value_in_the_stored_shape(scanned: Path) -> None:
    for line in (next((scanned / "evidence" / "raw").iterdir()) / "evidence.jsonl").read_text().splitlines():
        shape = ((json.loads(line)["payload"].get("fingerprint") or {}).get("json_shape")) or {}
        for field in shape.get("fields", []):
            assert set(field) <= {"name", "types", "empty", "shapes"}


def test_the_report_shows_blacked_out_rows_with_labels(scanned: Path) -> None:
    html = {p.name: p.read_text() for p in (scanned / "reports").rglob("*.html")}
    english, turkish = html["report.en.html"], html["report.tr.html"]
    assert "████████" in english and "looks like a hex hash (MD5-like)" in english and "looks like a JWT" in english
    assert "hex özete benziyor (MD5 benzeri)" in turkish
    assert "<code>data[].password</code>" in english
    assert "</code>: filled; shape: <code>" not in english  # the rows are shown once, not again as a sentence
