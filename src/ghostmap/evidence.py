"""Tamper-evident evidence: canonical JSON, SHA-256 hash chain, verification (D19).

Every run has its own folder. ``evidence.jsonl`` holds one record per line; each record contains the hash
of the previous one, so a changed, removed, inserted or moved record breaks the chain. The other files of
the folder ("artifacts") are covered by a record with their SHA-256. The last record, ``run_end``, seals
the run.

Limit: somebody who can write to the folder can calculate a completely new chain. Only the hash of the last
record ("head"), kept **outside** the folder, protects against that.

Records are written directly after each event and never changed. Response bodies and file contents never
reach this module. As a second layer, every string is checked again for JWTs and e-mail addresses. Long
tokens are not searched here because SHA-256 values look the same; the earlier layer masks them.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import signal
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import ValidationError

from ghostmap.models import EvidenceRecord, RecordType
from ghostmap.redaction import EMAIL_MASK, EMAIL_PATTERN, JWT_MASK, JWT_PATTERN

CHAIN_FILE = "evidence.jsonl"
GENESIS_HASH = "0" * 64

NO_ANCHOR_WARNING = (
    "not compared with an external head hash: a completely rewritten chain would not be noticed"
)

_ARTIFACT_NAME = re.compile(r"[a-z0-9_]+\.json")


class EvidenceError(Exception):
    """Evidence cannot be written or is not in the expected form."""


def late_redaction_warning(count: int) -> str:
    return f"{count} records required late redaction – an earlier masking layer missed something"


# --- canonical JSON -----------------------------------------------------------------------------------


def canonical_json(value: Any) -> bytes:
    """The one byte form of ``value``: sorted keys, no spaces, UTF-8, no floats."""
    _check_types(value)
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    try:
        return text.encode("utf-8")
    except UnicodeEncodeError as error:
        raise EvidenceError("text is not valid Unicode") from error


def _check_types(value: Any) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise EvidenceError(f"object key is not a string: {key!r}")
            _check_types(item)
    elif isinstance(value, list):
        for item in value:
            _check_types(item)
    elif value is not None and not isinstance(value, (str, int)):  # bool is an int
        raise EvidenceError(f"{type(value).__name__} is not allowed in evidence")


def record_hash(fields: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json({k: v for k, v in fields.items() if k != "hash"})).hexdigest()


# --- second redaction layer ---------------------------------------------------------------------------


def redact_late(value: Any) -> tuple[Any, bool]:
    """Mask JWTs and e-mail addresses in every string and key. Returns the value and "was anything found"."""
    if isinstance(value, str):
        masked = EMAIL_PATTERN.sub(EMAIL_MASK, JWT_PATTERN.sub(JWT_MASK, value))
        return masked, masked != value
    if isinstance(value, list):
        items = [redact_late(item) for item in value]
        return [item for item, _ in items], any(found for _, found in items)
    if isinstance(value, dict):
        pairs = [(redact_late(key), redact_late(item)) for key, item in value.items()]
        return {key[0]: item[0] for key, item in pairs}, any(key[1] or item[1] for key, item in pairs)
    return value, False


# --- writing --------------------------------------------------------------------------------------------


@contextmanager
def _no_interrupt() -> Iterator[None]:
    """Delay Ctrl+C until a record is complete; otherwise the next record would not fit the chain."""
    previous = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT})
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, previous)


def _create_file(path: Path) -> int:
    """Create a new file that only the user can read. Fails if it exists."""
    return os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)


class EvidenceWriter:
    """Writes one run folder. The folder must not exist yet: evidence is never overwritten."""

    def __init__(self, folder: Path, now: Callable[[], datetime] = lambda: datetime.now(UTC)) -> None:
        folder.parent.mkdir(parents=True, exist_ok=True)
        folder.mkdir(mode=0o700)
        self.folder = folder
        self.now = now
        self.head = GENESIS_HASH
        self.count = 0
        self.attempts = 0
        self.late_redactions = 0
        self.sealed = False
        self._file = os.fdopen(_create_file(folder / CHAIN_FILE), "wb")

    def append(self, record_type: RecordType, payload: dict[str, Any], late_redaction: bool = False) -> EvidenceRecord:
        """Mask, chain and store one record. It is on the disk when this method returns."""
        if self.sealed:
            raise EvidenceError("the run is sealed")
        payload, found = redact_late(payload)
        fields: dict[str, Any] = {
            "index": self.count,
            "evidence_id": evidence_id(self.count),
            "timestamp": self.now().isoformat(),
            "type": record_type,
            "payload": payload,
            "late_redaction": late_redaction or found,
            "prev_hash": self.head,
        }
        fields["hash"] = record_hash(fields)
        line = canonical_json(fields) + b"\n"
        with _no_interrupt():
            self._file.write(line)
            self._file.flush()
            os.fsync(self._file.fileno())
            self.head = fields["hash"]
            self.count += 1
            self.attempts += record_type == "attempt"
            self.late_redactions += fields["late_redaction"]
        return EvidenceRecord(**fields)

    def add_artifact(self, name: str, content: Any) -> EvidenceRecord:
        """Store ``content`` as a readable JSON file next to the chain and record its hash."""
        if not _ARTIFACT_NAME.fullmatch(name):
            raise EvidenceError(f"invalid artifact name: {name!r}")
        content, found = redact_late(content)
        _check_types(content)
        data = (json.dumps(content, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
        with os.fdopen(_create_file(self.folder / name), "wb") as file:
            file.write(data)
        payload = {"name": name, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
        return self.append("artifact", payload, late_redaction=found)

    def seal(self, status: str, **details: Any) -> EvidenceRecord:
        """Write ``run_end``. Nothing can be added afterwards."""
        counts = {
            "records_before_seal": self.count,
            "attempts": self.attempts,
            "late_redactions": self.late_redactions,
        }
        record = self.append("run_end", {"status": status, **details, **counts})
        self.sealed = True
        return record

    def close(self) -> None:
        self._file.close()

    def __enter__(self) -> EvidenceWriter:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


def evidence_id(index: int) -> str:
    return f"E-{index + 1:04}"


# --- verification -----------------------------------------------------------------------------------------


@dataclass
class VerifyResult:
    """``invalid``: something does not fit. ``incomplete``: the chain is sound but has no seal."""

    problems: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    sealed: bool = False
    records: int = 0
    late_redactions: int = 0
    head: str | None = None

    @property
    def status(self) -> Literal["valid", "invalid", "incomplete"]:
        if self.problems:
            return "invalid"
        return "valid" if self.sealed else "incomplete"


def verify(folder: Path, expected_head: str | None = None) -> VerifyResult:
    """Check a run folder without changing anything and without network access."""
    result = VerifyResult()
    try:
        data = (folder / CHAIN_FILE).read_bytes()
    except OSError as error:
        result.problems.append(f"{CHAIN_FILE} cannot be read: {type(error).__name__}")
        return result

    records = _read_chain(data, result)
    result.records = len(records)
    result.late_redactions = sum(record.late_redaction for record in records)
    result.head = records[-1].hash if records else None

    if not result.problems:  # after a broken record, the rest cannot be judged
        _check_seal(records, result)
        _check_artifacts(folder, records, result)
        _check_references(records, result)

    if expected_head is None:
        result.warnings.append(NO_ANCHOR_WARNING)
    elif expected_head.strip().lower() != result.head:
        result.problems.append("the head hash differs from the expected one")
    if result.late_redactions:
        result.warnings.append(late_redaction_warning(result.late_redactions))
    return result


def _reject(message: str) -> Callable[[str], Any]:
    def reject(value: str) -> Any:
        raise ValueError(f"{message}: {value}")

    return reject


def _read_chain(data: bytes, result: VerifyResult) -> list[EvidenceRecord]:
    """Read records until the first problem."""
    lines = data.split(b"\n")
    unfinished = lines.pop()  # empty if the file ends with a newline, as it should
    records: list[EvidenceRecord] = []
    prev_hash = GENESIS_HASH
    for index, line in enumerate(lines):
        problem = None
        try:
            fields = json.loads(
                line,
                parse_float=_reject("float"),
                parse_constant=_reject("constant"),
            )
            record = EvidenceRecord.model_validate(fields)
            if canonical_json(fields) != line:  # also finds duplicate keys
                problem = "is not canonical JSON"
            elif record.index != index or record.evidence_id != evidence_id(index):
                problem = "has the wrong number (a record was removed, inserted or moved)"
            elif record.prev_hash != prev_hash:
                problem = "does not continue the previous record"
            elif record_hash(fields) != record.hash:
                problem = "does not match its hash (the content was changed)"
        except (ValueError, ValidationError, EvidenceError, RecursionError) as error:
            problem = f"cannot be read: {type(error).__name__}"
        if problem is not None:
            result.problems.append(f"record {evidence_id(index)} (line {index + 1}) {problem}")
            return records
        records.append(record)
        prev_hash = record.hash
    if not records:
        result.problems.append("the chain is empty")
    elif records[0].type != "run_start":
        result.problems.append("the first record is not run_start")
    if unfinished:
        if records and records[-1].type == "run_end":
            result.problems.append("there is data after the seal")
        else:
            result.warnings.append("the last line is unfinished; the run probably stopped while writing")
    return records


def _check_seal(records: list[EvidenceRecord], result: VerifyResult) -> None:
    ends = [record.index for record in records if record.type == "run_end"]
    if not ends:
        result.warnings.append("the run has no seal (run_end): it stopped early or the end was cut off")
        return
    if ends != [len(records) - 1]:
        result.problems.append("there are records after the seal")
        return
    result.sealed = True
    expected = {
        "records_before_seal": len(records) - 1,
        "attempts": sum(record.type == "attempt" for record in records),
        "late_redactions": sum(record.late_redaction for record in records[:-1]),
    }
    for name, value in expected.items():
        if records[-1].payload.get(name) != value:
            result.problems.append(f"the seal states a wrong number of {name}")


def _check_artifacts(folder: Path, records: list[EvidenceRecord], result: VerifyResult) -> None:
    known = {CHAIN_FILE}
    for record in records:
        if record.type != "artifact":
            continue
        name = record.payload.get("name")
        if not isinstance(name, str) or not _ARTIFACT_NAME.fullmatch(name):
            result.problems.append(f"record {record.evidence_id} has an invalid artifact name")
            continue
        known.add(name)
        path = folder / name
        if path.is_symlink() or not path.is_file():
            result.problems.append(f"{name} is missing")
        elif hashlib.sha256(path.read_bytes()).hexdigest() != record.payload.get("sha256"):
            result.problems.append(f"{name} was changed")
    for path in sorted(folder.iterdir()):
        if path.name not in known:
            # A crash between writing a file and its record leaves such a file too.
            (result.problems if result.sealed else result.warnings).append(f"unexpected file: {path.name}")


def _check_references(records: list[EvidenceRecord], result: VerifyResult) -> None:
    attempts = {r.evidence_id: r.payload.get("request_target") for r in records if r.type == "attempt"}
    sources = attempts.keys() | {r.evidence_id for r in records if r.type == "artifact"}
    for record in records:
        if record.type == "check":
            for reference in record.payload.get("evidence_ids", []):
                if reference not in sources:
                    result.problems.append(f"record {record.evidence_id} refers to missing evidence: {reference}")
        if record.type != "observation":
            continue
        for reference in record.payload.get("attempt_ids", []):
            if attempts.get(reference) != record.payload.get("request_target"):
                result.problems.append(f"record {record.evidence_id} refers to a wrong attempt: {reference}")
