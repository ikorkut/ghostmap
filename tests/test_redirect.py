"""Tests for the redirect allowlist check (D11 changed, T-IMP-45, T-GRP-15). No network: respx only."""

import hashlib
import json
from pathlib import Path

import httpx
import pytest
import respx

from ghostmap.checks import run_checks
from ghostmap.checks.base import Response
from ghostmap.checks.redirect import check, destination
from ghostmap.i18n import load

GITHUB = "https://github.com/juice-shop/juice-shop"
CRYPTO = "https://blockchain.info/address/1AbKfgvw9psQ41NbLi8kufDQTezwG8DRZm"


def answer(target: str, status: int = 302, location: str | None = None, number: int = 1, **other) -> Response:
    headers = [("content-type", "text/plain")] + ([("location", location)] if location is not None else [])
    return Response(target, f"E-{number:04}", status, headers, **other)


def both(to: str, status: int = 302, location: str | None = None) -> list[Response]:
    target = f"/redirect?to={to}"
    return [answer(target, status, location, 1), answer(target, status, location, 2)]


def outcome(responses: list[Response], failed=()) -> list[tuple[str, str]]:
    return [(fact.outcome, fact.key) for _, fact in check(responses, failed)]


@pytest.mark.parametrize(
    ("target", "found"),
    [
        (f"/redirect?to={GITHUB}", GITHUB),
        (f"/redirect?to={CRYPTO}", CRYPTO),
        ("/redirect?to=/profile", None),  # not an external destination
        ("/redirect?to=javascript:alert(1)", None),
        ("/redirect?to=", None),
        (f"/redirect?to={GITHUB}&to=https://owasp.org", None),  # two values: not judged
        (f"/other?to={GITHUB}", None),
        ("/redirect", None),
    ],
)
def test_destination(target: str, found: str | None) -> None:
    assert destination(target) == found


def test_an_accepted_destination_is_an_issue() -> None:
    assert outcome(both(GITHUB, 302, GITHUB)) == [("issue", "check.redirect.external_accepted")] * 2


@pytest.mark.parametrize("status", [301, 303, 307, 308])
def test_every_redirect_status_counts(status: int) -> None:
    assert {o for o, _ in outcome(both(GITHUB, status, GITHUB))} == {"issue"}


@pytest.mark.parametrize(
    ("status", "location"),
    [(406, None), (200, None), (302, "https://github.com/"), (302, GITHUB + "/x"), (302, "/"), (200, GITHUB)],
)
def test_a_refused_or_changed_destination_is_a_pass(status: int, location: str | None) -> None:
    assert {key for _, key in outcome(both(GITHUB, status, location))} == {"check.redirect.refused"}


def test_two_different_answers_are_inconclusive() -> None:
    target = f"/redirect?to={GITHUB}"
    found = outcome([answer(target, 302, GITHUB, 1), answer(target, 406, None, 2)])
    assert found == [("inconclusive", "check.redirect.attempts_differ")] * 2


def test_a_different_location_in_the_second_attempt_is_inconclusive() -> None:
    target = f"/redirect?to={GITHUB}"
    found = outcome([answer(target, 302, GITHUB, 1), answer(target, 302, "https://github.com/", 2)])
    assert {o for o, _ in found} == {"inconclusive"}


@pytest.mark.parametrize("count", [1, 3])
def test_one_or_three_answers_are_inconclusive(count: int) -> None:
    """One answer: the other attempt failed or was not made; three: the first two differed or one failed (D8)."""
    target = f"/redirect?to={GITHUB}"
    found = outcome([answer(target, 302, GITHUB, n) for n in range(count)])
    assert set(found) == {("inconclusive", "check.redirect.attempt_failed")}


def test_a_failed_attempt_makes_the_result_inconclusive() -> None:
    assert {o for o, _ in outcome(both(GITHUB, 302, GITHUB), failed={f"/redirect?to={GITHUB}"})} == {"inconclusive"}
    assert {o for o, _ in outcome(both(GITHUB, 302, GITHUB), failed={"/other"})} == {"issue"}


def test_canaries_default_answers_and_non_redirects_are_not_judged() -> None:
    target = f"/redirect?to={GITHUB}"
    assert outcome([answer(target, 302, GITHUB, n, role="canary") for n in (1, 2)]) == []
    assert outcome([answer(target, 302, GITHUB, n, is_default=True) for n in (1, 2)]) == []
    assert outcome(both("/profile", 302, "/profile")) == []


def test_each_destination_is_its_own_result() -> None:
    results = [r for r in run_checks([*both(GITHUB, 302, GITHUB), *both(CRYPTO, 302, CRYPTO)]) if r.check_id == "redirect.allowlist"]
    assert sorted(r.message.params["destination"] for r in results) == sorted([GITHUB, CRYPTO])
    assert all(r.outcome == "issue" and len(r.evidence_ids) == 2 for r in results)


def test_without_any_redirect_request_the_check_says_so() -> None:
    (result,) = [r for r in run_checks([answer("/", 200)]) if r.check_id == "redirect.allowlist"]
    assert (result.outcome, result.message.key) == ("inconclusive", "check.redirect.no_response")


def test_no_text_says_outdated() -> None:
    """GhostMap cannot know that a destination is outdated (T-GRP-15)."""
    for language in ("en", "tr"):
        texts = {k: v for k, v in load(language).messages.items() if "redirect" in k}
        assert texts and not any(word in text.lower() for text in texts.values() for word in ("outdated", "eski"))


# --- in a scan: requests only to the destinations of the code, never followed

BASE = "http://127.0.0.1:3000"


def scan(tmp_path: Path, second_github_fails: bool = False):
    from ghostmap.cli import run_scan
    from ghostmap.http import GhostMapClient
    from ghostmap.report import build_report
    from ghostmap.scope import RateLimiter, RequestBudget, ScopeGuard

    script = f"[`href`,`./redirect?to={GITHUB}`],{{url:`./redirect?to={CRYPTO}`}}".encode()
    policy = {
        "approved_by": "Tester", "approved_on": "2026-01-01",
        "files": [{"url": BASE + "/main.js", "sha256": hashlib.sha256(script).hexdigest()}],
        "requests": [{"request": f"/redirect?to={GITHUB}", "reason": "t"}, {"request": f"/redirect?to={CRYPTO}", "reason": "t"}],
    }  # fmt: skip
    (tmp_path / "policy").mkdir()
    (tmp_path / "policy" / "approved_probes.json").write_text(json.dumps(policy))
    client = GhostMapClient(guard=ScopeGuard(budget=RequestBudget(150), rate_limiter=RateLimiter(delay=0)))
    github = [httpx.Response(302, headers={"Location": GITHUB}), httpx.ConnectTimeout("t") if second_github_fails else
              httpx.Response(302, headers={"Location": GITHUB}), httpx.Response(302, headers={"Location": GITHUB})]
    with respx.mock(assert_all_called=False) as router:
        router.get(BASE + "/").respond(200, headers={"Content-Type": "text/html"}, content=b'<script src="main.js"></script>')
        router.get(BASE + "/main.js").respond(200, headers={"Content-Type": "text/javascript"}, content=script)
        router.get(BASE + "/redirect", params={"to": GITHUB}).mock(side_effect=github)
        router.get(BASE + "/redirect", params={"to": CRYPTO}).respond(302, headers={"Location": CRYPTO})
        router.route(host="127.0.0.1", port=3000).respond(404, text="nothing here")
        outside = router.route(host__regex=r"^(?!127\.0\.0\.1$).*").respond(200)
        folder = run_scan("trial", root=tmp_path, client=client).folder
        sent = [str(call.request.url) for call in router.calls]
    assert not outside.called and all(url.startswith(BASE) for url in sent)  # never followed
    return build_report(folder), sent


def test_both_destinations_form_one_potential_finding(tmp_path: Path) -> None:
    report, _ = scan(tmp_path)
    assert not [f for f in report.findings if f.check_id == "redirect.allowlist"]
    (found,) = [f for f in report.potential if f.check_id == "redirect.allowlist"]
    assert (found.observation_confidence, found.impact, found.status) == ("high", "low", "potential")
    assert found.description is not None and found.description.params == {"count": 2}
    assert {"T-IMP-45", "T-STAT-2", "T-GRP-15"} <= set(found.rule_ids) and found.remediation == ["T-REM-17"]
    assert sorted(p.target_path for p in found.paths) == sorted([f"/redirect?to={GITHUB}", f"/redirect?to={CRYPTO}"])
    assert load("en").text(found.description) == (
        "The redirect allowlist accepts 2 external destinations; review whether each is still needed."
    )


def test_a_failed_attempt_leaves_that_destination_inconclusive(tmp_path: Path) -> None:
    report, sent = scan(tmp_path, second_github_fails=True)
    (found,) = [f for f in report.potential if f.check_id == "redirect.allowlist"]
    assert [p.target_path for p in found.paths] == [f"/redirect?to={CRYPTO}"] and found.description.params == {"count": 1}
    unclear = [p.target_path for f in report.inconclusive for p in f.paths if p.check_id == "redirect.allowlist"]
    assert unclear == [f"/redirect?to={GITHUB}"]
    assert sum("github" in url for url in sent) == 3  # the third attempt after the failure (D8), still not trusted
