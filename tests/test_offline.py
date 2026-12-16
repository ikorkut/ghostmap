"""Tests for running the checks on stored evidence. The evidence is synthetic."""

import hashlib
from pathlib import Path

import pytest

from ghostmap.checks import run_checks
from ghostmap.checks.offline import INFERRED_INDEX_HEADERS, responses_from_evidence
from ghostmap.evidence import CHAIN_FILE, EvidenceWriter

INDEX_SHA = hashlib.sha256(b"index").hexdigest()


def attempt(target: str, role: str = "probe", label: str | None = None, sha: str = INDEX_SHA, status: int | None = 200, **other):
    shape = other.pop("json_shape", None)
    return {
        "role": role, "label": label, "request_target": target, "status_code": status,
        "headers": [["content-type", "text/html"], ["x-frame-options", "DENY"]],
        "fingerprint": {"sha256": sha, "json_shape": shape} if status else None,
        "baseline": None, **other,
    }  # fmt: skip


def write(folder: Path, *attempts: dict, kind: str = "trial", index_headers: list | None = None) -> Path:
    collection = {"index_status": 200, "index_sha256": INDEX_SHA}
    if index_headers is not None:
        collection["index_headers"] = index_headers
    with EvidenceWriter(folder) as evidence:
        evidence.append("run_start", {"kind": kind})
        evidence.add_artifact("collection.json", collection)
        for payload in attempts:
            evidence.append("attempt", payload)
        evidence.seal("completed")
    return folder


CANARY = attempt("/canary", "opening_canary", "/ canary 1")


def test_inferred_index_headers_are_marked_in_the_results(tmp_path: Path) -> None:
    responses = responses_from_evidence(write(tmp_path / "run", CANARY, attempt("/page", sha="other")))
    index = responses[0]
    assert (index.request_target, index.note, index.evidence_id) == ("/", INFERRED_INDEX_HEADERS, "E-0003")
    (result,) = [r for r in run_checks(responses) if r.check_id == "headers.frame_protection"]
    assert result.affected == ["/", "/page"]
    assert result.context == ["/: headers inferred from the / canary, not observed on /"]


@pytest.mark.parametrize("index_headers", [[], [["x-frame-options", "SAMEORIGIN"]]])
def test_stored_index_headers_are_always_preferred(tmp_path: Path, index_headers: list) -> None:
    index = responses_from_evidence(write(tmp_path / "run", CANARY, index_headers=index_headers))[0]
    assert (index.request_target, index.note, index.evidence_id) == ("/", None, "E-0002")
    assert index.headers == [tuple(header) for header in index_headers]


@pytest.mark.parametrize("kind", ["official", "something else"])
def test_headers_are_never_inferred_for_an_official_run(tmp_path: Path, kind: str) -> None:
    responses = responses_from_evidence(write(tmp_path / "run", CANARY, kind=kind))
    assert [(r.request_target, r.note) for r in responses] == [("/canary", None)]


@pytest.mark.parametrize(
    "other",
    [
        attempt("/canary", "opening_canary", "/ canary 1", sha="different body"),
        attempt("/canary", "opening_canary", "/ canary 1", status=203),
        attempt("/rest/canary", "opening_canary", "/rest canary 1"),
        attempt("/page"),
    ],
)
def test_headers_are_inferred_only_from_an_identical_root_canary(tmp_path: Path, other: dict) -> None:
    responses = responses_from_evidence(write(tmp_path / "run", other))
    assert all(r.note is None and r.request_target != "/" for r in responses)


def test_roles_defaults_and_failed_requests(tmp_path: Path) -> None:
    folder = write(
        tmp_path / "run",
        CANARY,
        attempt("/main.js.map", "source_map", baseline={"level": "exact", "reference": "/ canary 1"}),
        attempt("/a", baseline={"level": "similar", "reference": "/ canary 1"}),
        attempt("/failed", status=None),
    )
    found = [(r.request_target, r.role, r.is_default) for r in responses_from_evidence(folder)[1:]]
    assert found == [("/canary", "canary", False), ("/main.js.map", "source_map", True), ("/a", "page", False)]


def test_old_and_new_field_records(tmp_path: Path) -> None:
    old = {"fields": ["email"], "fields_truncated": True}
    new = {"fields": [{"name": "email", "types": ["null"], "empty": True}], "fields_truncated": False}
    folder = write(tmp_path / "run", attempt("/old", json_shape=old), attempt("/new", json_shape=new))
    found = [(r.json_fields, r.fields_complete) for r in responses_from_evidence(folder)]
    assert found == [({"email": None}, False), ({"email": True}, True)]


def test_changed_evidence_is_refused(tmp_path: Path) -> None:
    folder = write(tmp_path / "run", CANARY)
    data = (folder / CHAIN_FILE).read_bytes()
    (folder / CHAIN_FILE).write_bytes(data.replace(b"DENY", b"NONE"))
    with pytest.raises(ValueError, match="not valid"):
        responses_from_evidence(folder)
    folder = write(tmp_path / "other", CANARY)
    with pytest.raises(ValueError, match="not valid"):
        responses_from_evidence(folder, expected_head="0" * 64)
