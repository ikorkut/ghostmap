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


A = "http://127.0.0.1:3000/a.js"
B = "http://127.0.0.1:3000/b.js"


def data(**overrides) -> dict:
    fields = {
        "approved_by": "Tester",
        "approved_on": "2026-01-01",
        "files": [{"url": A, "sha256": "a" * 64}, {"url": B, "sha256": "b" * 64}],
        "requests": [{"request": "/rest/x?a=1", "reason": "test"}],
    }
    fields.update(overrides)
    return fields


# --- the document and the file agree


def test_document_lists_the_same_requests_and_reasons() -> None:
    probe_list = DOCUMENT.split("## 4. Approved probe list", 1)[1].split("\n## 5.", 1)[0]
    rows = re.findall(r"^\| \d+ \| `([^`]+)`[ †‡]*\| (.+?) \|$", probe_list, re.M)
    in_document = [(request, reason.replace("`", "")) for request, reason in rows]
    assert in_document == [(entry.request, entry.reason) for entry in load_approved_probes(POLICY_FILE).requests]


def test_document_shows_the_same_approval() -> None:
    approved = load_approved_probes(POLICY_FILE)
    assert f"**Approved by:** {approved.approved_by}\n" in DOCUMENT
    assert f"**Approval date:** {approved.approved_on.isoformat()}\n" in DOCUMENT
    rows = re.findall(r"^\| `(http[^`]+)` \| `([0-9a-f]{64})` \|$", DOCUMENT, re.M)
    assert rows == [(file.url, file.sha256) for file in approved.files]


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


@pytest.mark.parametrize(
    ("collected", "differences"),
    [
        ([(A, "a" * 64), (B, "b" * 64)], []),
        ([(B, "b" * 64), (A, "a" * 64)], []),  # the order of collection does not matter
        ([(A, "c" * 64), (B, "b" * 64)], [f"changed: {A}"]),
        ([(A, "a" * 64)], [f"removed: {B}"]),
        ([(A, "a" * 64), (B, "b" * 64), (B + "x", "b" * 64)], [f"added: {B}x"]),
        ([], [f"removed: {A}", f"removed: {B}"]),
    ],
)
def test_manifest_covers_every_file(collected: list, differences: list[str]) -> None:
    assert ApprovedProbes(**data()).manifest_differences(collected) == differences


# --- invalid files are errors


def test_missing_file_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_approved_probes(tmp_path / "missing.json")


@pytest.mark.parametrize(
    "overrides",
    [
        {"files": []},
        {"files": [{"url": A, "sha256": ""}]},
        {"files": [{"url": B, "sha256": "b" * 64}, {"url": A, "sha256": "a" * 64}]},  # not sorted
        {"files": [{"url": A, "sha256": "a" * 64}, {"url": A, "sha256": "b" * 64}]},  # duplicate
        {"files": [{"url": "http://evil.com/a.js", "sha256": "a" * 64}]},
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


def test_standard_paths_are_the_fixed_list_in_document_file_and_code() -> None:
    """D36: the list in the code cannot grow without the rules of engagement and the approved file."""
    from ghostmap.standard_paths import STANDARD_PATHS

    section = DOCUMENT.split("## 7. Standard paths", 1)[1]
    rows = re.findall(r"^\| \d+ \| `([^`]+)` \| (.+?) \| (.+?) \|$", section, re.M)
    assert rows == [(e.path, e.document, e.reason) for e in STANDARD_PATHS]
    approved = load_approved_probes(POLICY_FILE)
    assert [(e.request, e.reason) for e in approved.standard_requests] == [(e.path, e.reason) for e in STANDARD_PATHS]
    numbers = [int(n) for n in re.findall(r"^\| (\d+) \| `", DOCUMENT, re.M)]
    assert numbers == list(range(1, len(numbers) + 1)) and numbers[-1] == len(approved.requests) + len(approved.standard_requests)


@pytest.mark.parametrize(
    "standard",
    [
        [{"request": "/.well-known/other.txt", "reason": "x"}],  # not on the fixed list
        [{"request": "/metrics", "reason": "x"}, {"request": "/metrics", "reason": "y"}],  # twice
    ],
)
def test_only_paths_of_the_fixed_list_can_be_approved_as_standard_paths(standard: list) -> None:
    with pytest.raises(ValidationError):
        ApprovedProbes.model_validate(data(standard_requests=standard))


def test_a_standard_path_cannot_also_be_a_code_request() -> None:
    with pytest.raises(ValidationError, match="approved twice"):
        base = data()
        ApprovedProbes.model_validate(base | {"requests": [*base["requests"], {"request": "/metrics", "reason": "x"}],
                                              "standard_requests": [{"request": "/metrics", "reason": "x"}]})


def test_an_approved_standard_path_is_allowed() -> None:
    approved = ApprovedProbes.model_validate(data(standard_requests=[{"request": "/metrics", "reason": "x"}]))
    assert approved.allows("/metrics") and not approved.allows("/.well-known/security.txt")
