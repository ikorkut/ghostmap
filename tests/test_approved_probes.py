"""Tests for the machine-readable approved probe list and its agreement with the document (D16)."""

import json
import re
from pathlib import Path

import pytest
from pydantic import ValidationError

from ghostmap.probe_policy import PROBE_DENYLIST, REVIEW_APPROVALS, ApprovedProbes, load_approved_probes

ROOT = Path(__file__).parent.parent
POLICY_FILE = ROOT / "policy" / "approved_probes.json"
DOCUMENT = (ROOT / "docs" / "rules-of-engagement.md").read_text(encoding="utf-8")


def data(**overrides) -> dict:
    fields = {
        "approved_by": "Tester",
        "approved_on": "2026-01-01",
        "script_path": "/main.js",
        "script_sha256": "a" * 64,
        "requests": [{"request": "/rest/x?a=1", "reason": "test"}],
    }
    fields.update(overrides)
    return fields


# --- the document and the file agree


def test_document_lists_the_same_requests_and_reasons() -> None:
    rows = re.findall(r"^\| \d+ \| `([^`]+)`[ †‡]*\| (.+?) \|$", DOCUMENT, re.M)
    in_document = [(request, reason.replace("`", "")) for request, reason in rows]
    assert in_document == [(entry.request, entry.reason) for entry in load_approved_probes(POLICY_FILE).requests]


def test_document_shows_the_same_approval() -> None:
    approved = load_approved_probes(POLICY_FILE)
    assert f"**Approved by:** {approved.approved_by}\n" in DOCUMENT
    assert f"**Approval date:** {approved.approved_on.isoformat()}\n" in DOCUMENT
    assert f"SHA-256 `{approved.script_sha256}`" in DOCUMENT


def test_document_matches_the_tables_in_the_code() -> None:
    by_hand = DOCUMENT.split("## 5. ")[1].split("## 6. ")[0]
    denied = DOCUMENT.split("## 6. ")[1]
    assert set(re.findall(r"^\| `([^`]+)`", by_hand, re.M)) == set(REVIEW_APPROVALS)
    assert dict(re.findall(r"^\| `([^`]+)` \| (.+?) \|$", denied, re.M)) == PROBE_DENYLIST


def test_requests_approved_by_hand_are_on_the_list() -> None:
    approved = load_approved_probes(POLICY_FILE)
    assert all(approved.allows(request) for request in REVIEW_APPROVALS)


# --- what the list allows


def test_only_the_exact_request_is_allowed() -> None:
    approved = ApprovedProbes(**data())
    assert approved.allows("/rest/x?a=1")
    for other in ("/rest/x", "/rest/x?a=2", "/rest/x/?a=1", "/REST/x?a=1"):
        assert not approved.allows(other)


def test_only_the_approved_script_is_covered() -> None:
    approved = ApprovedProbes(**data())
    assert approved.covers_script("a" * 64)
    assert not approved.covers_script("b" * 64)
    assert not approved.covers_script(None)


# --- invalid files are errors


def test_missing_file_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_approved_probes(tmp_path / "missing.json")


@pytest.mark.parametrize(
    "overrides",
    [
        {"script_sha256": ""},
        {"approved_by": ""},
        {"requests": []},
        {"requests": [{"request": "/rest/x", "reason": ""}]},
        {"requests": [{"request": "http://evil.com/x", "reason": "test"}]},
        {"requests": [{"request": "//evil.com/x", "reason": "test"}]},
        {"requests": [{"request": "/api/Users/{param1}", "reason": "test"}]},
        {"requests": [{"request": "/rest/x", "reason": "a"}, {"request": "/rest/x", "reason": "b"}]},
        {"requests": [{"request": "/rest/saveLoginIp/?a=1", "reason": "denylisted"}]},
        {"unknown_field": 1},
    ],
)
def test_invalid_file_is_an_error(tmp_path: Path, overrides: dict) -> None:
    path = tmp_path / "approved.json"
    path.write_text(json.dumps(data(**overrides)), encoding="utf-8")
    with pytest.raises(ValidationError):
        load_approved_probes(path)
