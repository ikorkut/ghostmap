"""Run the checks again on stored evidence, for example after a rule changed. Nothing is sent.

A scan does not use this module: it has the responses, including their bodies, in memory.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ghostmap.checks.base import Note, Response, attempt_response
from ghostmap.evidence import CHAIN_FILE, verify

INFERRED_INDEX_HEADERS = Note("note.index_headers_inferred", "headers inferred from the / canary, not observed on /")


def responses_from_evidence(folder: Path, expected_head: str | None = None) -> list[Response]:
    """Rebuild the responses without bodies. Refuses evidence that is not valid."""
    if verify(folder, expected_head).status != "valid":
        raise ValueError("the evidence is not valid")
    records = [json.loads(line) for line in (folder / CHAIN_FILE).read_bytes().splitlines()]
    attempts = [record for record in records if record["type"] == "attempt"]
    responses = [attempt_response(record["evidence_id"], record["payload"]) for record in attempts]
    return [response for response in (_index(folder, records, attempts), *responses) if response is not None]


def _index(folder: Path, records: list[dict[str, Any]], attempts: list[dict[str, Any]]) -> Response | None:
    collection = json.loads((folder / "collection.json").read_bytes())
    if "index_headers" in collection:
        artifact = next(r for r in records if r["type"] == "artifact" and r["payload"]["name"] == "collection.json")
        headers = [(name, value) for name, value in collection["index_headers"]]
        return Response("/", artifact["evidence_id"], collection["index_status"], headers)
    # Older evidence has no headers of the index page. They are inferred only for a trial run, and
    # only from a canary below / whose answer was byte-identical to the index page.
    if records[0]["payload"].get("kind") != "trial":
        return None
    for record in attempts:
        payload = record["payload"]
        fingerprint = payload["fingerprint"] or {}
        same = (payload["status_code"], fingerprint.get("sha256")) == (
            collection["index_status"],
            collection["index_sha256"],
        )
        if payload["role"] == "opening_canary" and (payload["label"] or "").startswith("/ ") and same:
            headers = [(name, value) for name, value in payload["headers"]]
            return Response("/", record["evidence_id"], payload["status_code"], headers, note=INFERRED_INDEX_HEADERS)
    return None
