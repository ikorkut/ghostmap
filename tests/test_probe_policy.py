"""Tests for the probe denylist and the review rule (D14)."""

import pytest

from ghostmap import probe_policy
from ghostmap.models import Candidate, QueryParam, SourceRef

SOURCE = SourceRef(file_url="http://127.0.0.1:3000/main.js", offset=0, line=1, column=1, pattern="A_class_host", snippet="x")
MINT = "/rest/web3/nftMintListen"


def candidate(path: str, **overrides) -> Candidate:
    fields = {
        "path": path,
        "category": "server_api",
        "parametric": False,
        "extraction_confidence": "high",
        "http_methods": ["GET"],
        "sources": [SOURCE],
    }
    fields.update(overrides)
    return Candidate(**fields)


# --- layer 1: denylist


@pytest.mark.parametrize("path", [MINT, MINT + "/", MINT.lower()])
def test_denylisted_path_is_never_eligible(path: str) -> None:
    c = candidate(path)
    assert "denylisted" in c.probe_block_reasons
    assert not c.probe_eligible


@pytest.mark.parametrize("path", ["/rest/saveLoginIp", "/rest/repeat-notification"])
def test_denylist_entries_from_the_review(path: str) -> None:
    assert "denylisted" in candidate(path).probe_block_reasons


def test_denylist_ignores_the_query() -> None:
    c = candidate(MINT, query=[QueryParam(name="a", kind="constant", value="1")])
    assert "denylisted" in c.probe_block_reasons


def test_denylist_does_not_match_neighbours() -> None:
    assert candidate("/rest/web3/nftUnlocked").probe_eligible


def test_approval_does_not_override_the_denylist(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(probe_policy.REVIEW_APPROVALS, MINT, "test")
    assert candidate(MINT).probe_block_reasons == ["denylisted"]


def test_every_entry_has_a_rationale() -> None:
    for table in (probe_policy.PROBE_DENYLIST, probe_policy.REVIEW_APPROVALS):
        assert all(reason.strip() for reason in table.values())


# --- layer 2: review rule


@pytest.mark.parametrize(
    "word",
    [
        "listen", "start", "stop", "reset", "delete", "remove", "apply", "submit",
        "mint", "erase", "logout", "checkout", "save", "repeat", "erasure", "register",
    ],
)
def test_action_word_needs_review(word: str) -> None:
    for path in (f"/rest/{word}", f"/rest/my{word.capitalize()}Now", f"/rest/{word}-all"):
        assert candidate(path).probe_block_reasons == ["needs_review"]


@pytest.mark.parametrize("path", ["/rest/languages", "/rest/admin/application-version", "/api/Products/"])
def test_plain_names_do_not_need_review(path: str) -> None:
    assert candidate(path).probe_eligible


def test_action_word_in_the_query_needs_review() -> None:
    c = candidate("/rest/job", query=[QueryParam(name="action", kind="constant", value="delete")])
    assert c.probe_block_reasons == ["needs_review"]


def test_candidate_without_a_known_method_needs_review() -> None:
    assert candidate("/rest/reset", http_methods=[]).probe_block_reasons == ["needs_review"]


def test_review_is_not_asked_where_no_request_would_be_sent() -> None:
    assert candidate("/rest/submit", http_methods=["POST"]).probe_block_reasons == ["method_outside_policy"]
    assert candidate("/checkout", category="client_route", http_methods=[]).probe_block_reasons == ["category_not_probeable"]


def test_reviewed_requests_are_eligible() -> None:
    assert candidate("/dataerasure", category="server_page").probe_eligible
    assert candidate("/rest/passkey/register-options").probe_eligible
    key = [QueryParam(name="key", kind="constant", value="nftMintChallenge")]
    assert candidate("/api/Challenges/", query=key).probe_eligible


def test_approval_covers_only_the_exact_request(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(probe_policy.REVIEW_APPROVALS, "/rest/start-info", "read-only, reviewed")
    assert candidate("/rest/start-info").probe_eligible
    with_query = candidate("/rest/start-info", query=[QueryParam(name="a", kind="constant", value="1")])
    assert with_query.probe_block_reasons == ["needs_review"]


def test_approval_does_not_lift_other_blocks(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(probe_policy.REVIEW_APPROVALS, "/rest/start/{param1}", "test")
    assert candidate("/rest/start/{param1}", parametric=True).probe_block_reasons == ["parametric"]
