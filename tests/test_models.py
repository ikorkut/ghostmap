"""Tests for the probe-eligibility rules on Candidate (D2, D4, D5, D10, D11)."""

import pytest

from ghostmap.models import Candidate, QueryParam, SourceRef

SOURCE = SourceRef(file_url="http://127.0.0.1:3000/main.js", offset=0, line=1, column=1, pattern="B_hostserver_concat", snippet="x")


def candidate(**overrides) -> Candidate:
    fields = {
        "path": "/rest/x",
        "category": "server_api",
        "parametric": False,
        "extraction_confidence": "high",
        "http_methods": ["GET"],
        "sources": [SOURCE],
    }
    fields.update(overrides)
    return Candidate(**fields)


def test_constant_get_server_path_is_eligible() -> None:
    c = candidate()
    assert c.probe_eligible
    assert c.probe_block_reasons == []


@pytest.mark.parametrize("category", ["client_route", "external_url", "unclassified", "noise"])
def test_non_server_categories_are_blocked(category: str) -> None:
    assert candidate(category=category).probe_block_reasons == ["category_not_probeable"]


def test_server_page_is_eligible() -> None:
    assert candidate(category="server_page").probe_eligible


@pytest.mark.parametrize(
    ("overrides", "reason"),
    [
        ({"parametric": True}, "parametric"),
        ({"unresolved": True}, "unresolved"),
        ({"http_methods": ["POST"]}, "method_outside_policy"),
        ({"http_methods": ["DELETE", "PUT"]}, "method_outside_policy"),
        ({"query": [QueryParam(name="token", kind="masked")]}, "masked_query_value"),
        ({"policy_blocks": ["redirect_variant_inventory_only"]}, "redirect_variant_inventory_only"),
    ],
)
def test_block_reasons(overrides: dict, reason: str) -> None:
    c = candidate(**overrides)
    assert reason in c.probe_block_reasons
    assert not c.probe_eligible


def test_get_with_other_methods_stays_eligible() -> None:
    assert candidate(http_methods=["GET", "PUT"]).probe_eligible


def test_unknown_method_is_eligible() -> None:
    assert candidate(http_methods=[], extraction_confidence="low").probe_eligible


def test_request_target_keeps_constant_query() -> None:
    c = candidate(path="/api/Challenges/", query=[QueryParam(name="key", kind="constant", value="exampleChallenge")])
    assert c.request_target == "/api/Challenges/?key=exampleChallenge"
    assert c.probe_eligible


def test_request_target_hides_dynamic_and_masked_values() -> None:
    c = candidate(query=[QueryParam(name="q", kind="dynamic"), QueryParam(name="token", kind="masked")])
    assert c.request_target == "/rest/x?q={dynamic}&token=<redacted>"


def test_serialised_candidate_contains_derived_fields() -> None:
    dumped = candidate(parametric=True).model_dump()
    assert dumped["probe_eligible"] is False
    assert dumped["probe_block_reasons"] == ["parametric"]
