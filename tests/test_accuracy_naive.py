"""Tests for the two simulated naive scanners (D28). Synthetic evidence only; nothing is sent."""

import json
from pathlib import Path

import pytest
from test_assessment import attempt
from test_report import ATTACK, ATTEMPTS, RUN, write
from typer.testing import CliRunner

from ghostmap import cli
from ghostmap.accuracy.naive import Review, ReviewDecision, markdown, simulate
from ghostmap.accuracy.measure import Verdict, Verdicts, measure
from ghostmap.i18n import load
from ghostmap.report import build_report


@pytest.fixture
def run(tmp_path: Path):
    extra = [attempt("/api/Products/", sha="products"), attempt("/canary-9", "opening_canary", sha="products")]
    folder = write(tmp_path, [*ATTEMPTS, *extra])
    return build_report(folder), folder


def section(run, verdict: str | None = None):
    from test_accuracy_measure import CORS, challenge, reference

    report, folder = run
    decided = None
    if verdict:
        off = [f for f in [*report.findings, *report.potential] if not any(p.check_id == "cors.allow_origin" for p in f.paths)]
        found = [Verdict(title=f.title.key, target_path=f.target_path, verdict=verdict, note="n") for f in off]
        decided = Verdicts(run=RUN, decided_by="İdil", date="2026-01-02", verdicts=found)
    return measure(report, folder, reference(challenge("cors", CORS)), "development", decided)


def test_how_many_ghostmap_findings_are_real(run) -> None:
    report, _ = run
    total = len(report.findings) + len(report.potential)
    assert section(run).ghostmap_verdict().key == "ui.accuracy.naive.verdicts_pending"
    real = section(run, "real").ghostmap_verdict()
    assert real.params == {"real": total, "total": total, "off_list": total - 1, "matched": 1}
    assert section(run, "false_alarm").ghostmap_verdict().params["real"] == 1
    assert load("en").text(real) == f"{total} of {total} findings are real weaknesses ({total - 1} not on the list, 1 matched challenges)"


def classes(found) -> dict:
    return {(f.kind, f.check_id, f.target_path): f.naive_class for f in found}


def test_an_answer_like_the_home_page_is_a_false_alarm_candidate(run) -> None:
    found = classes(simulate(*run).findings["naive_judging"])
    assert found[("exists", None, "/main.js.map")] == "false_alarm_candidate"
    assert found[("exists", None, "/api/Products/")] == "existence_claim"
    assert ("exists", None, ATTACK) not in found  # only 200 answers
    assert not any(path.startswith("/canary") for _, _, path in found)  # a naive scanner sends no canaries


def test_issues_are_reported_once_for_every_path(run) -> None:
    found = classes(simulate(*run).findings["naive_judging"])
    assert found[("issue", "csp.present", "/")] == "same_as_ghostmap"
    assert found[("issue", "csp.present", ATTACK)] == "duplicate"
    assert found[("issue", "disclosure.cache_control", "/rest/memories/")] == "duplicate"  # contributes to a finding
    assert "not_applicable" not in {kind for kind, _, _ in found}


def test_what_trust_did_not_report_is_dropped_by_trust_not_false(run) -> None:
    report, folder = run
    found = classes(simulate(report.model_copy(update={"findings": [], "potential": []}), folder).findings["naive_judging"])
    assert {c for (kind, _, _), c in found.items() if kind == "issue"} == {"dropped_by_trust"}


def test_a_potential_finding_is_reported_by_ghostmap(run) -> None:
    """D28, changed 2026-12-18: the redirect allowlist showed potential findings counted as dropped."""
    report, folder = run
    moved = report.model_copy(update={"findings": [], "potential": [*report.potential, *report.findings]})
    assert classes(simulate(moved, folder).findings["naive_judging"]) == classes(simulate(report, folder).findings["naive_judging"])


def test_the_context_variant_adds_every_not_applicable_result(run) -> None:
    result = simulate(*run)
    judging, context = result.findings["naive_judging"], result.findings["naive_context"]
    added = context[len(judging) :]
    assert context[: len(judging)] == judging and added
    assert {f.kind for f in added} == {"not_applicable"} and {f.naive_class for f in added} == {"false_alarm_candidate"}
    assert all(f.reason and f.reason.key == "ui.accuracy.naive.reason.not_applicable_here" for f in added)
    assert ("not_applicable", "headers.hsts", "/") in classes(added)


def test_a_candidate_carries_the_evidence_of_its_own_path(run) -> None:
    report, folder = run
    records = [json.loads(line) for line in (folder / "evidence.jsonl").read_bytes().splitlines()]
    own = {r["evidence_id"] for r in records if r["type"] == "attempt" and r["payload"]["request_target"] == ATTACK}
    found = [f for f in simulate(report, folder).findings["naive_context"] if f.target_path == ATTACK and f.check_id]
    assert found and all(set(f.evidence_ids) <= own for f in found)


def decide(result, chosen: str = "false_alarm") -> list[ReviewDecision]:
    return [
        ReviewDecision(kind=f.kind, check_id=f.check_id, target_path=f.target_path, decision=chosen, note="n")
        for f in result.findings["naive_context"] if f.naive_class == "false_alarm_candidate"
    ]  # fmt: skip


def test_only_decided_candidates_count_as_false_alarms(run) -> None:
    report, folder = run
    pending = simulate(report, folder)
    assert {s.false_alarms for s in pending.summaries} == {None}
    review = Review(run=RUN, decided_by="İdil", date="2026-01-02", decisions=decide(pending))
    decided = simulate(report, folder, review)
    assert [s.false_alarms for s in decided.summaries] == [s.by_class["false_alarm_candidate"] for s in pending.summaries]
    with pytest.raises(ValueError, match="not for"):
        simulate(report, folder, review.model_copy(update={"run": "other"}))
    with pytest.raises(ValueError, match="no decision for 1 candidates"):
        simulate(report, folder, review.model_copy(update={"decisions": review.decisions[1:]}))


def test_a_candidate_decided_as_duplicate_is_counted_as_duplicate(run) -> None:
    report, folder = run
    pending = simulate(report, folder)
    review = Review(run=RUN, decided_by="İdil", date="2026-01-02", decisions=decide(pending, "duplicate"))
    for before, after in zip(pending.summaries, simulate(report, folder, review).summaries, strict=True):
        assert after.false_alarms == 0 and after.by_class["false_alarm_candidate"] == 0
        assert after.by_class["duplicate"] == before.by_class["duplicate"] + before.by_class["false_alarm_candidate"]
    assert "| duplicate | n |" in markdown(simulate(report, folder, review), section(run))


def test_the_details_document_lists_every_candidate(run) -> None:
    result = simulate(*run)
    text = markdown(result, section(run))
    candidates = [f for f in result.findings["naive_context"] if f.naive_class == "false_alarm_candidate"]
    assert text.count("\n| ") == len(candidates) + 1  # the header row and one row each
    assert "same bytes as the home page" in text and "review pending" in text


def test_measure_with_naive(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    folder = write(tmp_path)
    monkeypatch.setattr(cli, "PROJECT_ROOT", tmp_path)
    result = CliRunner().invoke(cli.app, ["measure", str(folder), "--label", "development", "--naive", "--lang", "en"])
    assert result.exit_code == 0, result.output
    out = tmp_path / "reports" / RUN
    assert {"naive.json", "naive.md"} <= {p.name for p in out.iterdir()}
    html = (out / "report.en.html").read_text()
    assert "Compared with two simulated naive scanners" in html and "review pending" in html and "deliberately conservative" in html
    plain = CliRunner().invoke(cli.app, ["measure", str(folder), "--label", "development", "--lang", "en"])
    assert plain.exit_code == 0 and "simulated naive" not in (out / "report.en.html").read_text()


def test_check_results_on_canary_paths_are_left_out(run) -> None:
    from ghostmap.accuracy.naive import _from_checks
    from ghostmap.models import CheckResult

    report, _ = run
    result = CheckResult(check_id="headers.nosniff", outcome="issue", summary="x", affected=["/canary-1", "/"])
    found = _from_checks([result], "issue", {"/canary-1"}, {}, report)
    assert [f.target_path for f in found] == ["/"]



def test_simulate_knows_the_canary_paths(run, monkeypatch: pytest.MonkeyPatch) -> None:
    from ghostmap.accuracy import naive

    seen = []
    monkeypatch.setattr(naive, "_from_checks", lambda results, outcome, canaries, *rest: seen.append(canaries) or [])
    naive.simulate(*run)
    assert seen[0] == {"/canary-1", "/canary-2", "/canary-9"}
