"""Judge a finished run: read its evidence, collect the facts for the trust engine, apply the rules.

Nothing is sent. The judgement can be repeated at any time and always gives the same result for the same evidence.
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from ghostmap.checks.legacy import with_message
from ghostmap.evidence import CHAIN_FILE, verify
from ghostmap.extractor import derived_from
from ghostmap.models import MATCHING_LEVELS, CheckResult, SourceLocation
from ghostmap.prober import area_of
from ghostmap.standard_paths import source_kind
from ghostmap.trust import Assessment, PathFacts, evaluate

DENIED_TEXT = "Blocked illegal activity"
# The headers that the checks read. Others, such as Date, differ between any two responses.
CHECKED_HEADERS = frozenset(
    {
        "access-control-allow-credentials", "access-control-allow-origin", "cache-control", "content-security-policy",
        "content-security-policy-report-only", "content-type", "permissions-policy", "referrer-policy", "server",
        "set-cookie", "x-content-type-options", "x-frame-options", "x-powered-by",
    }
)  # fmt: skip

Records = list[dict[str, Any]]


def assess_evidence(folder: Path, expected_head: str | None = None) -> Assessment:
    """Findings of a stored run. Refuses evidence that is not valid."""
    if verify(folder, expected_head).status != "valid":
        raise ValueError("the evidence is not valid")
    records = [json.loads(line) for line in (folder / CHAIN_FILE).read_bytes().splitlines()]
    results = [with_message(CheckResult(**record["payload"])) for record in records if record["type"] == "check"]
    if not results:
        raise ValueError("the evidence has no check results")
    collection = json.loads((folder / "collection.json").read_bytes())
    extraction = json.loads((folder / "extraction.json").read_bytes())

    answered = {
        record["evidence_id"]: record["payload"]
        for record in records
        if record["type"] == "attempt" and record["payload"]["status_code"] is not None
    }
    evidence: dict[str, set[str]] = {}
    for evidence_id, payload in answered.items():
        evidence.setdefault(payload["request_target"], set()).add(evidence_id)
    index_id = next(r["evidence_id"] for r in records if r["type"] == "artifact" and r["payload"]["name"] == "collection.json")
    evidence.setdefault("/", set()).add(index_id)

    facts = _probe_facts(records, answered, _sources(extraction)) | _canary_facts(answered)
    facts["/"] = _index_facts(collection, index_id, answered)
    for evidence_id, payload in answered.items():
        if payload["role"] == "source_map":
            facts[payload["request_target"]] = PathFacts(
                status_codes=(payload["status_code"],),
                repeats=frozenset({evidence_id}),
                matches_default_response=payload["baseline"]["level"] in MATCHING_LEVELS if payload["baseline"] else None,
            )
    baseline = next(record["payload"]["result"] for record in records if record["type"] == "baseline_check")
    return evaluate(
        results,
        facts,
        evidence,
        now=datetime.fromisoformat(records[-1]["timestamp"]),
        baseline=baseline,
        denied_with_500=_denied_with_500(answered),
    )


def _sources(extraction: dict[str, Any]) -> dict[str, tuple[SourceLocation, ...]]:
    found: dict[str, tuple[SourceLocation, ...]] = {}
    for candidate in extraction["candidates"]:
        target = candidate["request_target"]
        places = tuple(
            SourceLocation(
                file_url=s["file_url"], offset=s["offset"], derived_from=derived_from(target, s, extraction["candidates"]),
                **source_kind(s),
            )
            for s in candidate["sources"]
        )
        found[candidate["request_target"]] = found.get(candidate["request_target"], ()) + places
    return found


def _probe_facts(
    records: Records, answered: dict[str, dict[str, Any]], sources: dict[str, tuple[SourceLocation, ...]]
) -> dict[str, PathFacts]:
    facts = {}
    for observation in (record["payload"] for record in records if record["type"] == "observation"):
        ids = [i for i in observation["attempt_ids"] if i in answered]
        if not ids:
            continue
        shapes = [(answered[i]["fingerprint"] or {}).get("json_shape") or {} for i in ids]
        facts[observation["request_target"]] = PathFacts(
            status_codes=tuple(answered[i]["status_code"] for i in ids),
            repeats=frozenset(ids),
            content_varies=observation["stability"] == "content_varies",
            matches_default_response=observation["matches_default_response"],
            fields_complete=not any(shape.get("fields_truncated") for shape in shapes),
            sources=sources.get(observation["request_target"], ()),
        )
    return facts


def _canary_facts(answered: dict[str, dict[str, Any]]) -> dict[str, PathFacts]:
    """The two opening canaries of an area repeat each other. A closing canary stands alone."""
    facts = {}
    for evidence_id, payload in answered.items():
        if not payload["role"].endswith("_canary"):
            continue
        area = area_of(payload["request_target"])
        same_area = {
            i: p for i, p in answered.items() if p["role"] == "opening_canary" and area_of(p["request_target"]) == area
        }
        group = same_area if payload["role"] == "opening_canary" else {evidence_id: payload}
        facts[payload["request_target"]] = PathFacts(
            status_codes=tuple(p["status_code"] for p in group.values()), repeats=frozenset(group)
        )
    return facts


def _index_facts(collection: dict[str, Any], index_id: str, answered: dict[str, dict[str, Any]]) -> PathFacts:
    """``/`` is requested once. A ``/`` canary repeats it if body, status and all checked headers are the same."""
    identical = frozenset(
        evidence_id
        for evidence_id, payload in answered.items()
        if payload["role"] == "opening_canary"
        and payload["status_code"] == collection["index_status"]
        and (payload["fingerprint"] or {}).get("sha256") == collection["index_sha256"]
        and _checked(payload["headers"]) == _checked(collection["index_headers"])
    )
    return PathFacts(status_codes=(collection["index_status"],), repeats=frozenset({index_id}), identical=identical)


def _checked(headers: list[list[str]]) -> list[tuple[str, str]]:
    return sorted((name.lower(), value) for name, value in headers if name.lower() in CHECKED_HEADERS)


def _denied_with_500(answered: dict[str, dict[str, Any]]) -> dict[str, set[str]]:
    found: dict[str, set[str]] = {}
    for evidence_id, payload in answered.items():
        title = (payload["fingerprint"] or {}).get("title") or ""
        if payload["status_code"] == 500 and DENIED_TEXT in title:
            found.setdefault(payload["request_target"], set()).add(evidence_id)
    return found
