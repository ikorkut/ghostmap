"""Tests for the evidence chain and its verification (D19). Temporary folders only."""

import json
import os
import signal
import stat
from datetime import UTC, datetime
from pathlib import Path

import pytest

from ghostmap.evidence import (
    CHAIN_FILE,
    NO_ANCHOR_WARNING,
    EvidenceError,
    EvidenceWriter,
    canonical_json,
    record_hash,
    redact_late,
    verify,
)

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl"
MAIL = "user@example.com"


def write_run(folder: Path, seal: bool = True, value: str = "a") -> str:
    """A small complete run. Returns the head hash."""
    with EvidenceWriter(folder, now=lambda: datetime(2026, 1, 1, tzinfo=UTC)) as evidence:
        evidence.append("run_start", {"run": "test"})
        evidence.add_artifact("collection.json", {"files": []})
        evidence.append("attempt", {"request_target": "/rest/a", "value": value})  # E-0003
        evidence.append("attempt", {"request_target": "/rest/b", "value": value})  # E-0004
        evidence.append("observation", {"request_target": "/rest/a", "attempt_ids": ["E-0003"]})
        if seal:
            evidence.seal("completed", requests_used=2)
        return evidence.head


@pytest.fixture
def run(tmp_path: Path) -> Path:
    write_run(tmp_path / "run")
    return tmp_path / "run"


def lines_of(run: Path) -> list[dict]:
    return [json.loads(line) for line in (run / CHAIN_FILE).read_bytes().splitlines()]


def store(run: Path, records: list[dict], rechain: bool = False) -> None:
    """Write records back; with ``rechain`` like an attacker who recalculates all hashes."""
    previous = "0" * 64
    for index, record in enumerate(records):
        if rechain:
            record.update(index=index, evidence_id=f"E-{index + 1:04}", prev_hash=previous)
            record["hash"] = record_hash(record)
            previous = record["hash"]
    (run / CHAIN_FILE).write_bytes(b"".join(canonical_json(record) + b"\n" for record in records))


# --- canonical JSON


def test_canonical_json_has_one_form() -> None:
    assert canonical_json({"b": 1, "a": ["ı", None, True]}) == '{"a":["ı",null,true],"b":1}'.encode()
    assert canonical_json({"a": 1, "b": 2}) == canonical_json({"b": 2, "a": 1})


@pytest.mark.parametrize("value", [1.5, float("nan"), {"a": [0.1]}, {1: "a"}, b"bytes", "\ud800"])
def test_values_without_one_form_are_refused(value: object) -> None:
    with pytest.raises(EvidenceError):
        canonical_json(value)


# --- writing


def test_complete_run_is_valid(run: Path) -> None:
    result = verify(run)
    assert (result.status, result.problems, result.records) == ("valid", [], 6)
    assert result.warnings == [NO_ANCHOR_WARNING]


def test_records_are_chained(run: Path) -> None:
    records = lines_of(run)
    assert [r["evidence_id"] for r in records] == [f"E-000{n}" for n in range(1, 7)]
    assert records[0]["prev_hash"] == "0" * 64
    assert all(later["prev_hash"] == earlier["hash"] for earlier, later in zip(records, records[1:]))


def test_existing_folder_is_never_overwritten(run: Path) -> None:
    before = (run / CHAIN_FILE).read_bytes()
    with pytest.raises(FileExistsError):
        EvidenceWriter(run)
    assert (run / CHAIN_FILE).read_bytes() == before


def test_existing_empty_folder_is_refused_too(tmp_path: Path) -> None:
    (tmp_path / "run").mkdir()
    with pytest.raises(FileExistsError):
        EvidenceWriter(tmp_path / "run")


def test_only_the_user_can_read_the_evidence(run: Path) -> None:
    assert stat.S_IMODE(run.stat().st_mode) == 0o700
    assert {stat.S_IMODE(path.stat().st_mode) for path in run.iterdir()} == {0o600}


def test_nothing_can_be_added_after_the_seal(tmp_path: Path) -> None:
    with EvidenceWriter(tmp_path / "run") as evidence:
        evidence.append("run_start", {})
        evidence.seal("completed")
        with pytest.raises(EvidenceError):
            evidence.append("attempt", {})


@pytest.mark.parametrize("name", ["../x.json", "/tmp/x.json", "evidence.jsonl", "A.json", ""])
def test_artifact_names_cannot_leave_the_folder(tmp_path: Path, name: str) -> None:
    with EvidenceWriter(tmp_path / "run") as evidence, pytest.raises(EvidenceError):
        evidence.add_artifact(name, {})


def test_each_record_is_readable_directly_after_writing(tmp_path: Path) -> None:
    with EvidenceWriter(tmp_path / "run") as evidence:
        for count in range(1, 4):
            evidence.append("run_start" if count == 1 else "attempt", {"n": count})
            assert verify(tmp_path / "run").records == count


def test_ctrl_c_while_writing_does_not_break_the_chain(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with EvidenceWriter(tmp_path / "run") as evidence:
        evidence.append("run_start", {})
        with monkeypatch.context() as patch, pytest.raises(KeyboardInterrupt):
            patch.setattr(os, "fsync", lambda _: os.kill(os.getpid(), signal.SIGINT))
            evidence.append("attempt", {})
        evidence.seal("aborted")
    result = verify(tmp_path / "run")
    assert (result.status, result.records) == ("valid", 3)


# --- late redaction


def test_late_redaction_masks_values_and_keys() -> None:
    value = {"a": [f"x {JWT}"], MAIL: 1, "n": None}
    assert redact_late(value) == ({"a": ["x <jwt>"], "<email>": 1, "n": None}, True)
    assert redact_late({"sha256": "a" * 64}) == ({"sha256": "a" * 64}, False)


def test_late_redaction_is_marked_counted_and_reported(tmp_path: Path) -> None:
    with EvidenceWriter(tmp_path / "run") as evidence:
        evidence.append("run_start", {})
        evidence.append("attempt", {"text": JWT})
        evidence.add_artifact("extraction.json", {"text": MAIL})
        evidence.seal("completed")
    content = b"".join(path.read_bytes() for path in (tmp_path / "run").iterdir())
    assert JWT.encode() not in content and MAIL.encode() not in content
    assert [r["late_redaction"] for r in lines_of(tmp_path / "run")] == [False, True, True, False]
    result = verify(tmp_path / "run")
    assert result.status == "valid"
    assert "2 records required late redaction – an earlier masking layer missed something" in result.warnings


# --- tampering


def change(records: list[dict]) -> None:
    records[2]["payload"]["value"] = "changed"


def change_and_rehash(records: list[dict]) -> None:
    change(records)
    records[2]["hash"] = record_hash(records[2])


def remove(records: list[dict]) -> None:
    del records[2]


def insert(records: list[dict]) -> None:
    records.insert(2, dict(records[2]))


def swap(records: list[dict]) -> None:
    records[2], records[3] = records[3], records[2]


def change_mark(records: list[dict]) -> None:
    records[2]["late_redaction"] = True


@pytest.mark.parametrize("tamper", [change, change_and_rehash, remove, insert, swap, change_mark])
def test_tampering_is_found(run: Path, tamper) -> None:
    records = lines_of(run)
    tamper(records)
    store(run, records)
    result = verify(run)
    assert result.status == "invalid"
    assert len(result.problems) == 1  # the first broken record is named
    assert result.problems[0].startswith(("record E-0003", "record E-0004"))


@pytest.mark.parametrize("wrong", [{"index": 7}, {"evidence_id": "E-0009"}])
def test_wrong_number_with_correct_hash_is_found(run: Path, wrong: dict) -> None:
    last = lines_of(run)[-1] | wrong
    last["hash"] = record_hash(last)
    store(run, [*lines_of(run)[:-1], last])
    assert "has the wrong number" in verify(run).problems[0]


def test_duplicate_key_is_found(run: Path) -> None:
    data = (run / CHAIN_FILE).read_bytes()
    (run / CHAIN_FILE).write_bytes(data.replace(b'{"evidence_id"', b'{"index":0,"evidence_id"', 1))
    assert verify(run).status == "invalid"


def test_rewritten_chain_is_found_only_with_the_external_head(run: Path) -> None:
    head = lines_of(run)[-1]["hash"]
    records = lines_of(run)
    change(records)
    store(run, records, rechain=True)
    without = verify(run)
    assert (without.status, NO_ANCHOR_WARNING in without.warnings) == ("valid", True)
    assert verify(run, expected_head=head).problems == ["the head hash differs from the expected one"]


def test_correct_external_head_removes_the_warning(run: Path) -> None:
    head = lines_of(run)[-1]["hash"]
    result = verify(run, expected_head=f" {head.upper()}\n")
    assert (result.status, result.warnings) == ("valid", [])


def test_cut_off_end_is_incomplete_and_found_with_the_head(run: Path) -> None:
    records = lines_of(run)
    store(run, records[:-1])
    assert verify(run).status == "incomplete"
    assert verify(run, expected_head=records[-1]["hash"]).status == "invalid"


def test_run_without_seal_is_incomplete(tmp_path: Path) -> None:
    write_run(tmp_path / "run", seal=False)
    assert verify(tmp_path / "run").status == "incomplete"


def test_unfinished_last_line_after_a_crash_is_incomplete(tmp_path: Path) -> None:
    write_run(tmp_path / "run", seal=False)
    with (tmp_path / "run" / CHAIN_FILE).open("ab") as file:
        file.write(b'{"index":5')
    result = verify(tmp_path / "run")
    assert (result.status, result.records) == ("incomplete", 5)


def test_data_after_the_seal_is_found(run: Path) -> None:
    with (run / CHAIN_FILE).open("ab") as file:
        file.write(b"x")
    assert verify(run).status == "invalid"


def test_records_after_the_seal_are_found(run: Path) -> None:
    records = lines_of(run)
    store(run, [*records, dict(records[2])], rechain=True)
    assert verify(run).problems == ["there are records after the seal"]


def test_wrong_numbers_in_the_seal_are_found(run: Path) -> None:
    records = lines_of(run)
    del records[3]
    store(run, records, rechain=True)
    assert set(verify(run).problems) == {
        "the seal states a wrong number of records_before_seal",
        "the seal states a wrong number of attempts",
    }


def test_changed_missing_and_unexpected_files_are_found(run: Path) -> None:
    (run / "collection.json").write_text("{}")
    (run / "extra.txt").write_text("x")
    assert verify(run).problems == ["collection.json was changed", "unexpected file: extra.txt"]
    (run / "collection.json").unlink()
    assert "collection.json is missing" in verify(run).problems


def test_artifact_path_outside_the_folder_is_refused(run: Path) -> None:
    records = lines_of(run)
    records[1]["payload"]["name"] = "../secret.json"
    store(run, records, rechain=True)
    assert "record E-0002 has an invalid artifact name" in verify(run).problems


@pytest.mark.parametrize(("reference", "valid"), [("E-0002", True), ("E-0003", False), ("E-0099", False)])
def test_check_must_refer_to_existing_evidence(tmp_path: Path, reference: str, valid: bool) -> None:
    writer = EvidenceWriter(tmp_path / "checked")
    writer.append("run_start", {"run": "test"})
    writer.add_artifact("collection.json", {})
    writer.append("baseline_check", {})
    writer.append("check", {"evidence_ids": [reference]})
    writer.seal("completed")
    problems = verify(tmp_path / "checked").problems
    assert problems == ([] if valid else [f"record E-0004 refers to missing evidence: {reference}"])


@pytest.mark.parametrize("reference", ["E-0004", "E-0099"])
def test_observation_must_refer_to_its_own_attempts(run: Path, reference: str) -> None:
    records = lines_of(run)
    records[4]["payload"]["attempt_ids"] = [reference]
    store(run, records, rechain=True)
    assert verify(run).problems == [f"record E-0005 refers to a wrong attempt: {reference}"]


@pytest.mark.parametrize(
    "line",
    [b"not json", b"[]", b'{"index":0,"index":0}', b'{"index":0.0}', b'{"index":NaN}', b"\xff", b"[" * 100_000],
)
def test_unreadable_lines_are_problems_not_crashes(run: Path, line: bytes) -> None:
    (run / CHAIN_FILE).write_bytes(line + b"\n")
    assert verify(run).status == "invalid"


def test_other_json_form_of_the_same_data_is_found(run: Path) -> None:
    records = lines_of(run)
    (run / CHAIN_FILE).write_text("".join(json.dumps(record) + "\n" for record in records))
    assert verify(run).problems == ["record E-0001 (line 1) is not canonical JSON"]


def test_missing_or_empty_chain(tmp_path: Path) -> None:
    assert verify(tmp_path).status == "invalid"
    (tmp_path / CHAIN_FILE).write_bytes(b"")
    assert verify(tmp_path).status == "invalid"


def test_verify_changes_nothing(run: Path) -> None:
    before = {path.name: (path.read_bytes(), path.stat().st_mtime_ns) for path in run.iterdir()}
    verify(run)
    assert before == {path.name: (path.read_bytes(), path.stat().st_mtime_ns) for path in run.iterdir()}
