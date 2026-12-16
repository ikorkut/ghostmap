"""Tests for judging stored evidence. The evidence is synthetic; nothing is sent."""

from pathlib import Path

import pytest

from ghostmap.assessment import assess_evidence
from ghostmap.checks import run_checks
from ghostmap.checks.base import Response, attempt_response
from ghostmap.evidence import CHAIN_FILE, EvidenceWriter

HTML = [["content-type", "text/html"]]
JSON = [["content-type", "application/json"], ["x-content-type-options", "nosniff"]]
MAIN = "http://127.0.0.1:3000/main.js"


def attempt(target: str, role: str = "probe", status: int | None = 200, headers: list | None = None, **other) -> dict:
    body = {"sha256": other.pop("sha", "index"), "title": other.pop("title", None), "json_shape": other.pop("shape", None)}
    return {
        "role": role, "label": None, "request_target": target, "status_code": status,
        "headers": HTML if headers is None else headers, "fingerprint": body if status else None, "baseline": None, **other,
    }  # fmt: skip


def canaries(sha: str = "index", headers: list | None = None) -> list[dict]:
    return [attempt(f"/canary-{n}", "opening_canary", sha=sha, headers=headers) for n in (1, 2)]


def write(
    folder: Path, attempts: list[dict], baseline: str = "stable", stability: str = "stable", matches: bool | None = False
) -> Path:
    """The same record types as a scan; the check results come from the real checks."""
    with EvidenceWriter(folder) as evidence:
        evidence.append("run_start", {"kind": "trial"})
        collection = {"index_status": 200, "index_sha256": "index", "index_headers": [*HTML, ["date", "x"]]}
        index_id = evidence.add_artifact("collection.json", collection).evidence_id
        targets = list(dict.fromkeys(a["request_target"] for a in attempts if a["role"] == "probe"))
        candidates = [{"request_target": t, "sources": [{"file_url": MAIN, "offset": 7, "line": 1}]} for t in targets]
        evidence.add_artifact("extraction.json", {"candidates": candidates})
        responses = [Response("/", index_id, 200, [("content-type", "text/html")])]
        ids: dict[str, list[str]] = {}
        for payload in attempts:
            evidence_id = evidence.append("attempt", payload).evidence_id
            if payload["role"] == "probe":
                ids.setdefault(payload["request_target"], []).append(evidence_id)
            response = attempt_response(evidence_id, payload, b"")
            responses += [response] if response else []
        for target in targets:
            observation = {"request_target": target, "stability": stability, "matches_default_response": matches}
            evidence.append("observation", {**observation, "attempt_ids": ids[target]})
        evidence.append("baseline_check", {"result": baseline})
        for result in run_checks(responses):
            evidence.append("check", result.model_dump(mode="json"))
        evidence.seal("completed")
    return folder


def paths(folder: Path, check_id: str) -> dict[str | None, tuple[str, str, str]]:
    found = [p for f in assess_evidence(folder).findings for p in f.paths if p.check_id == check_id]
    return {p.target_path: (p.observation_confidence, p.impact, p.status) for p in found}


def test_index_page_is_confirmed_by_identical_canaries(tmp_path: Path) -> None:
    folder = write(tmp_path / "run", canaries(headers=[*HTML, ["date", "other"]]))
    assert paths(folder, "csp.present")["/"] == ("high", "medium", "finding")
    finding = next(f for f in assess_evidence(folder).findings if f.check_id == "csp.present")
    assert len(finding.evidence_id) == 3  # the index page and both canaries


@pytest.mark.parametrize("other", [{"sha": "x"}, {"headers": [*HTML, ["content-security-policy", "default-src 'self'"]]}])
def test_index_page_is_not_confirmed_by_a_different_canary(tmp_path: Path, other: dict) -> None:
    folder = write(tmp_path / "run", canaries(**other))
    assert paths(folder, "csp.present")["/"] == ("medium", "medium", "potential")


def test_two_passes_confirm_a_path_and_a_failed_one_does_not(tmp_path: Path) -> None:
    attempts = [attempt("/a", headers=JSON), attempt("/b", headers=JSON)] * 2
    attempts[3] = attempt("/b", status=None)
    found = paths(write(tmp_path / "run", attempts), "headers.nosniff")
    assert (found["/a"][0], found["/b"][0]) == ("high", "medium")


def test_different_status_or_result_weakens_the_confidence(tmp_path: Path) -> None:
    attempts = [attempt("/a", headers=JSON), attempt("/a", status=500, headers=JSON)]
    attempts += [attempt("/b", headers=JSON), attempt("/b", headers=JSON[:1])]
    folder = write(tmp_path / "run", attempts)
    assert paths(folder, "headers.nosniff")["/a"][0] == "low"
    both = [p for f in assess_evidence(folder).findings for p in f.paths if p.target_path == "/b"]
    results = {(p.status, p.observation_confidence) for p in both if p.check_id == "headers.nosniff"}
    assert results == {("pass", "medium"), ("potential", "medium")}


def test_incomplete_fields_are_passed_on(tmp_path: Path) -> None:
    fields = [{"name": "password", "types": ["string"], "empty": True}]
    shape = {"fields": fields, "fields_truncated": True, "record_count": None}
    found = paths(write(tmp_path / "run", [attempt("/a", headers=JSON, shape=shape)] * 2), "disclosure.sensitive_fields")
    assert found["/a"] == ("low", "medium", "potential")


def test_content_that_varies_does_not_matter(tmp_path: Path) -> None:
    folder = write(tmp_path / "run", [attempt("/a", headers=JSON)] * 2, stability="content_varies")
    finding = next(f for f in assess_evidence(folder).findings if f.check_id == "headers.nosniff" and f.target_path == "/a")
    assert finding.observation_confidence == "high" and "T-CONF-7" in finding.rule_ids
    assert (finding.source[0].file_url, finding.source[0].offset) == (MAIN, 7)


def test_canaries_of_one_area_confirm_each_other(tmp_path: Path) -> None:
    errors = [attempt(f"/rest/canary-{n}", "opening_canary", 500) for n in (1, 2)]
    errors += [attempt("/api/canary-1", "opening_canary", 500), attempt("/rest/canary-3", "closing_canary", 500)]
    found = paths(write(tmp_path / "run", errors), "disclosure.stack_trace")
    assert {target: values[0] for target, values in found.items()} == {
        "/rest/canary-1": "high", "/rest/canary-2": "high", "/api/canary-1": "medium", "/rest/canary-3": "medium",
    }  # fmt: skip


@pytest.mark.parametrize(("status", "expected"), [(200, "false_alarm"), (404, "pass")])
def test_source_map_with_the_default_response(tmp_path: Path, status: int, expected: str) -> None:
    folder = write(tmp_path / "run", [attempt("/main.js.map", "source_map", status, baseline={"level": "exact"})])
    assert paths(folder, "disclosure.source_map")["/main.js.map"] == ("medium", "none", expected)


def test_real_source_map_is_potential_because_it_is_requested_once(tmp_path: Path) -> None:
    shape = {"fields": [{"name": n, "types": ["string"], "empty": False} for n in ("mappings", "sources")]}
    shape |= {"fields_truncated": False, "record_count": None}
    record = attempt("/main.js.map", "source_map", headers=JSON, shape=shape, baseline={"level": "different"})
    found = paths(write(tmp_path / "run", [record]), "disclosure.source_map")
    assert found["/main.js.map"] == ("medium", "medium", "potential")


def test_approved_path_with_the_default_response(tmp_path: Path) -> None:
    folder = write(tmp_path / "run", [attempt("/a", baseline={"level": "exact"})] * 2, matches=True)
    assert paths(folder, "probe.default_response") == {"/a": ("high", "none", "false_alarm")}


def test_denied_access_with_500_is_passed_on(tmp_path: Path) -> None:
    denied = "Error: Blocked illegal activity by x"
    records = [attempt("/rest/a", status=500, title=denied), attempt("/rest/c", status=403, title=denied)]
    records.append(attempt("/rest/b", status=500, title="Error: other"))
    found = assess_evidence(write(tmp_path / "run", records))
    assert [(n.check_id, n.target_path) for n in found.without_rule] == [("T-GRP-6", "/rest/a")]


@pytest.mark.parametrize("baseline", ["drift", "not_completed"])
def test_baseline_is_passed_on(tmp_path: Path, baseline: str) -> None:
    folder = write(tmp_path / "run", [*canaries(), *[attempt("/a")] * 2], baseline=baseline)
    statuses = {p.status for f in assess_evidence(folder).findings for p in f.paths}
    assert "potential" in statuses and "finding" not in statuses


def test_the_same_evidence_gives_the_same_result(tmp_path: Path) -> None:
    folder = write(tmp_path / "run", canaries())
    assert assess_evidence(folder) == assess_evidence(folder)


def test_changed_evidence_is_refused(tmp_path: Path) -> None:
    folder = write(tmp_path / "run", canaries())
    with pytest.raises(ValueError, match="not valid"):
        assess_evidence(folder, expected_head="0" * 64)
    chain = folder / CHAIN_FILE
    chain.write_bytes(chain.read_bytes().replace(b"canary-1", b"canary-9"))
    with pytest.raises(ValueError, match="not valid"):
        assess_evidence(folder)


def test_evidence_without_check_results_is_refused(tmp_path: Path) -> None:
    with EvidenceWriter(tmp_path / "run") as evidence:
        evidence.append("run_start", {"kind": "trial"})
        evidence.seal("completed")
    with pytest.raises(ValueError, match="no check results"):
        assess_evidence(tmp_path / "run")
