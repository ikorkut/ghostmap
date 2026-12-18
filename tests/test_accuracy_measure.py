"""Tests for `ghostmap measure` (backlog item 2, D27). Synthetic evidence and a small synthetic reference list; no network."""

import json
from pathlib import Path

import pytest
from test_report import ATTACK, RUN, write
from typer.testing import CliRunner

from ghostmap import cli
from ghostmap.accuracy.measure import MeasureError, Verdict, Verdicts, measure
from ghostmap.accuracy.reference import Challenge, JuiceShop, Reference
from ghostmap.i18n import LANGUAGES, load
from ghostmap.models import Message
from ghostmap.report import build_report, write_built
from ghostmap.report.build import SurfaceItem


def challenge(key: str, full: dict | None = None, first: dict | None = None, reasons: list[str] | None = None) -> Challenge:
    decision = "in_scope" if full else "out_of_scope"
    return Challenge(
        key=key, name=key.title(), category="c", difficulty=1, decision=decision,
        reasons=reasons if reasons is not None else ([] if full else ["needs_payload"]), note="", full=full, first_step=first,
    )  # fmt: skip


def reference(*challenges: Challenge) -> Reference:
    return Reference(status="test", juice_shop=JuiceShop(version="1.0.0", sha256={}), challenges=list(challenges))


CORS = {"kind": "finding", "check_id": "cors.allow_origin", "paths": ["/rest/memories/"]}


def item(target: str, category: str = "client_route", probed: bool = False, reasons: list[str] | None = None) -> SurfaceItem:
    return SurfaceItem(
        request_target=target, category=category, methods=["GET"], parametric=False, confidence="high", noise_rule=None,
        probed=probed, not_probed_reasons=reasons or [], runtime_params_omitted=False, source=[],
    )  # fmt: skip


@pytest.fixture
def run(tmp_path: Path):
    folder = write(tmp_path)
    report = build_report(folder)
    surface = report.attack_surface
    extra = [item("/score-board"), item("/redirect?to=https://b.example/", "server_page", reasons=["redirect_variant_inventory_only"])]
    report = report.model_copy(update={"attack_surface": surface.model_copy(update={"items": [*surface.items, *extra]})})
    return report, folder


def results(run, *challenges: Challenge, **options):
    report, folder = run
    section = measure(report, folder, reference(*challenges), options.pop("label", "development"), **options)
    return section, {c.key: c for c in section.challenges}


def reasons_of(result) -> list[str]:
    return [m.key.removeprefix("ui.accuracy.miss.") for m in result.why_missed]


def test_every_result_type(run) -> None:
    section, found = results(
        run,
        challenge("found", CORS),
        challenge("inventory", {"kind": "inventory", "paths": ["/score-board"]}),
        challenge("first", {"kind": "request", "paths": ["/nowhere"]}, CORS),
        challenge("first_out", None, CORS),
        challenge("missed", {"kind": "request", "paths": ["/nowhere"]}),
        challenge("out", None, None),
        challenge("off", None, None, ["disabled_here"]),
    )
    assert {k: r.result for k, r in found.items()} == {
        "found": "found", "inventory": "found_in_inventory", "first": "found_first_step", "first_out": "found_first_step",
        "missed": "missed", "out": "out_of_scope", "off": "not_counted",
    }  # fmt: skip
    assert section.counts == {
        "found": 1, "found_in_inventory": 1, "found_first_step": 2, "missed": 1, "out_of_scope": 1, "not_counted": 1
    }  # fmt: skip
    assert section.out_of_scope_by_reason == {"needs_payload": 2}  # not counted: not listed
    assert found["first"].first_step == "shown" and found["missed"].first_step is None


@pytest.mark.parametrize(
    ("expect", "reasons"),
    [
        ({"kind": "request", "paths": ["/nowhere"]}, ["not_extracted"]),
        ({"kind": "inventory", "paths": ["/nowhere"]}, ["not_extracted", "unextractable"]),
        ({"kind": "inventory", "paths": ["/rest/memories/"]}, ["other_category"]),
        ({"kind": "request", "paths": ["/.well-known/security.txt"]}, ["not_in_standard_paths"]),
        ({"kind": "request", "paths": ["/metrics"]}, ["not_in_standard_paths"]),
        ({"kind": "request", "paths": ["/redirect?to=https://b.example/"]}, ["own_policy"]),
        ({"kind": "request", "paths": ["/rest/once"]}, ["not_probed"]),
        ({"kind": "request", "paths": ["/main.js.map"]}, ["default_answer"]),
        ({"kind": "request", "paths": [ATTACK]}, ["not_answered"]),
        ({"kind": "finding", "check_id": "disclosure.not_a_check", "paths": ["/ftp"]}, ["no_check"]),
        ({"kind": "finding", "check_id": "headers.hsts"}, ["check_found_nothing"]),
        ({"kind": "finding", "check_id": "headers.hsts", "paths": ["/rest/memories/"]}, ["check_found_nothing"]),
        ({"kind": "js_observation", "rule": "d"}, ["not_implemented"]),
    ],
)
def test_why_a_challenge_was_missed_comes_from_the_evidence(run, expect: dict, reasons: list[str]) -> None:
    report, folder = run
    if reasons == ["not_extracted", "unextractable"]:
        surface = report.attack_surface
        hidden = surface.model_copy(update={"not_extractable": [surface.items[0].source[0]]})
        run = (report.model_copy(update={"attack_surface": hidden}), folder)
    section, found = results(run, challenge("x", expect))
    assert found["x"].result == "missed" and reasons_of(found["x"]) == reasons
    named = [m.params for m in section.runtime_routes]  # D37
    assert named == ([{"count": 1, "names": found["x"].name}] if "unextractable" in reasons else [])


def test_a_request_needs_a_success_that_is_not_the_default_answer(run) -> None:
    """docs/accuracy.md: "found" needs a finding that shows the weakness; an answered request alone is the attack
    surface (corrected 2026-12-18, the reference list unchanged)."""
    _, found = results(run, challenge("x", {"kind": "request", "paths": ["/rest/memories/", "/main.js.map"]}))
    assert found["x"].result == "found_in_inventory" and found["x"].found_as is None
    _, found = results(run, challenge("y", {"kind": "request", "paths": ["/main.js.map"]}))
    assert found["y"].result == "missed"  # only the default answer


def test_an_inconclusive_judgement_is_named(run) -> None:
    report, folder = run
    finding = report.findings[0]
    path = finding.paths[0].model_copy(update={"check_id": "headers.hsts", "target_path": "/rest/memories/"})
    unclear = finding.model_copy(update={"status": "inconclusive", "paths": [path]})
    run = (report.model_copy(update={"inconclusive": [unclear]}), folder)
    _, found = results(run, challenge("x", {"kind": "finding", "check_id": "headers.hsts", "paths": ["/rest/memories/"]}))
    assert reasons_of(found["x"]) == ["judged_inconclusive"]


def test_a_first_step_that_was_not_shown_is_explained_too(run) -> None:
    listing = {"kind": "finding", "check_id": "disclosure.not_a_check", "paths": ["/ftp"]}
    _, found = results(run, challenge("in", {"kind": "request", "paths": ["/nowhere"]}, listing), challenge("out", None, listing))
    assert reasons_of(found["in"]) == ["not_extracted", "no_check"] and found["in"].first_step == "not_shown"
    assert found["out"].result == "out_of_scope" and reasons_of(found["out"]) == ["no_check"]


# --- findings without a challenge


def test_findings_that_answer_no_challenge_wait_for_a_verdict(run) -> None:
    report, _ = run
    section, _ = results(run, challenge("found", CORS))
    titles = [n.title.key for n in section.not_on_list]
    shown = [f for f in [*report.findings, *report.potential] if not any(p.check_id == "cors.allow_origin" for p in f.paths)]
    assert titles == [f.title.key for f in shown] and titles
    assert {n.verdict for n in section.not_on_list} == {"pending"}


def test_verdicts_are_shown_and_must_fit_the_run(run) -> None:
    report, _ = run
    first = report.findings[0]
    verdict = Verdict(title=first.title.key, target_path=first.target_path, verdict="real", note="Checked by hand.")
    decided = Verdicts(run=RUN, decided_by="İdil", date="2026-01-02", verdicts=[verdict])
    section, _ = results(run, verdicts=decided)
    assert (section.not_on_list[0].verdict, section.not_on_list[0].note) == ("real", "Checked by hand.")
    with pytest.raises(MeasureError, match="not for"):
        results(run, verdicts=decided.model_copy(update={"run": "2026-01-03-other"}))
    stale = verdict.model_copy(update={"title": "finding.gone.title"})
    with pytest.raises(MeasureError, match="out of date"):
        results(run, verdicts=decided.model_copy(update={"verdicts": [verdict, stale]}))


def test_a_trial_never_gives_the_official_numbers(run) -> None:
    with pytest.raises(MeasureError, match="official"):
        results(run, label="official")


# --- report


def test_the_section_is_written_in_both_languages_and_only_by_measure(tmp_path: Path, run) -> None:
    report, folder = run
    section, _ = results(run, challenge("found", CORS), challenge("missed", {"kind": "request", "paths": ["/metrics"]}))
    files = {p.name: p.read_text() for p in write_built(report, tmp_path / "out", LANGUAGES, section)}
    assert json.loads(files["accuracy.json"])["label"] == "development"
    assert "How accurate is GhostMap?" in files["report.en.html"] and "GhostMap ne kadar isabetli?" in files["report.tr.html"]
    assert "Development measurement" in files["report.en.html"] and "is a standard path" in files["report.en.html"]
    plain = {p.name: p.read_text() for p in write_built(report, tmp_path / "plain", LANGUAGES)}
    assert "accuracy.json" not in plain and "How accurate" not in plain["report.en.html"]
    assert "accuracy" not in plain["report.json"]


def test_every_reason_code_and_miss_has_a_text() -> None:
    texts = load("en").messages
    for code in Challenge.model_fields["reasons"].annotation.__args__[0].__args__:
        assert f"ui.accuracy.reason.{code}" in texts


def test_measure_command(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    folder = write(tmp_path)
    monkeypatch.setattr(cli, "PROJECT_ROOT", tmp_path)
    result = CliRunner().invoke(cli.app, ["measure", str(folder), "--label", "development", "--lang", "en"])
    assert result.exit_code == 0, result.output
    assert "Measured 2026-01-01-test (development)" in result.output
    assert {p.name for p in (tmp_path / "reports" / RUN).iterdir()} == {"report.json", "accuracy.json", "report.en.html"}
    refused = CliRunner().invoke(cli.app, ["measure", str(folder), "--label", "official"])
    assert refused.exit_code == 1 and "official" in refused.output
    assert CliRunner().invoke(cli.app, ["measure", str(folder)]).exit_code == 2  # the label is required


def test_texts_of_the_section_are_used(run) -> None:
    """A miss message renders in both languages without a missing parameter."""
    section, _ = results(run, challenge("x", {"kind": "request", "paths": ["/rest/once"]}))
    for language in LANGUAGES:
        for message in section.challenges[0].why_missed:
            assert load(language).text(Message(key=message.key, params=message.params))


def test_canary_requests_never_count_as_requests_to_the_application(run) -> None:
    report, folder = run
    canary = next(
        json.loads(line)["payload"]["request_target"]
        for line in (folder / "evidence.jsonl").read_bytes().splitlines()
        if json.loads(line)["type"] == "attempt" and json.loads(line)["payload"]["role"].endswith("canary")
    )
    _, found = results(run, challenge("x", {"kind": "request", "paths": [canary]}))
    assert found["x"].result == "missed"


def test_a_finding_on_another_path_does_not_count(run) -> None:
    _, found = results(run, challenge("x", {**CORS, "paths": ["/elsewhere"]}))
    assert found["x"].result == "missed"


def test_a_secret_in_a_verdict_note_stops_the_report(tmp_path: Path, run) -> None:
    from ghostmap.report.privacy import PrivacyError

    report, _ = run
    first = report.findings[0]
    verdict = Verdict(title=first.title.key, target_path=first.target_path, verdict="real", note="key Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8")
    section, _ = results(run, verdicts=Verdicts(run=RUN, decided_by="İdil", date="2026-01-02", verdicts=[verdict]))
    with pytest.raises(PrivacyError):
        write_built(report, tmp_path / "out", ["en"], section)
    assert not (tmp_path / "out").exists()


def test_every_reason_of_out_of_scope_is_a_limitation_of_every_report(run) -> None:
    from ghostmap.accuracy.reference import NOT_COUNTED, ReasonCode
    from ghostmap.report.build import NOT_TESTED

    report, _ = run
    codes = set(ReasonCode.__args__) - NOT_COUNTED
    assert {key.rsplit(".", 1)[1] for key in NOT_TESTED} == codes
    assert set(NOT_TESTED) <= {item.key for item in report.limitations}
    assert set(NOT_TESTED) <= load("tr").pending_review
    assert "ui.limit.listed_files_not_requested" in {item.key for item in report.limitations}  # D29


@pytest.mark.parametrize(
    ("one", "other", "same"),
    [("/ftp", "/ftp/", True), ("/ftp/", "/ftp", True), ("/a/b", "/a/b/", True), ("/", "/", True),
     ("/ftp/legal.md", "/ftp/legal.md/", False), ("/x?a=1", "/x/?a=1", False), ("/ftp", "/ftp2/", False)],
)  # fmt: skip
def test_only_folder_entries_ignore_the_trailing_slash(one: str, other: str, same: bool) -> None:
    from ghostmap.accuracy.measure import folder_key

    assert (folder_key(one) == folder_key(other)) is same


def test_a_finding_on_a_folder_matches_with_or_without_slash(run) -> None:
    _, found = results(run, challenge("x", {**CORS, "paths": ["/rest/memories"]}))
    assert found["x"].result == "found"
    _, found = results(run, challenge("y", {"kind": "request", "paths": ["/main.js.map/"]}))
    assert found["y"].result == "missed"  # a file path is compared exactly


def test_first_steps_from_one_observation_are_named_once(run) -> None:
    section, found = results(run, challenge("a", first=CORS), challenge("b", first=CORS), challenge("c", first=CORS))
    assert [found[k].result for k in "abc"] == ["found_first_step"] * 3
    assert [(m.key, m.params) for m in section.shared_first_steps] == [
        ("ui.accuracy.shared_first_step.generic", {"count": 3, "check": "cors.allow_origin", "path": "/rest/memories/"})
    ]


def test_a_single_first_step_or_one_that_was_not_shown_needs_no_note(run) -> None:
    unseen = {"kind": "finding", "check_id": "cors.allow_origin", "paths": ["/nowhere"]}
    section, _ = results(run, challenge("a", first=CORS), challenge("b", first=unseen), challenge("c", first=unseen))
    assert section.shared_first_steps == []


def test_a_shared_directory_listing_uses_the_observed_folder() -> None:
    """İdil's sentence: "Six of these first steps come from one observation: the /ftp/ directory listing." """
    from ghostmap.i18n import load

    text = load("en").text(Message(key="ui.accuracy.shared_first_step.directory_listing", params={"count": 6, "path": "/ftp/"}))
    assert text == "6 of these first steps come from one observation: the /ftp/ directory listing."


def test_the_change_of_d11_is_said_in_every_section(run) -> None:
    from ghostmap.i18n import load

    section, _ = results(run, challenge("a", CORS))
    assert [m.key for m in section.rule_changes] == ["ui.accuracy.rule_change.d11"]
    assert ("This rule was changed after the development measurement showed Outdated Allowlist as missed (own_policy); "
            "the reference list was not changed.") in load("en").text(section.rule_changes[0])


def test_a_shared_first_step_names_the_path_that_was_observed(run) -> None:
    written = {"kind": "finding", "check_id": "cors.allow_origin", "paths": ["/rest/memories"]}  # no slash in the list
    section, _ = results(run, challenge("a", first=written), challenge("b", first=written))
    assert section.shared_first_steps[0].params["path"] == "/rest/memories/"


def test_the_notes_are_shown_in_both_languages(tmp_path: Path, run) -> None:
    report, _ = run
    section, _ = results(run, challenge("a", first=CORS), challenge("b", first=CORS))
    files = write_built(report, tmp_path / "out", LANGUAGES, section)
    html = {p.name: p.read_text() for p in files if p.suffix == ".html"}
    assert "2 of these first steps come from one observation" in html["report.en.html"]
    assert "Bu ilk adımlardan 2 tanesi tek bir gözlemden geliyor" in html["report.tr.html"]
    assert "Rule changes after a development measurement" in html["report.en.html"]
    assert "Outdated Allowlist" in html["report.en.html"] and "Outdated Allowlist" in html["report.tr.html"]


def as_potential(run):
    """The same run, with the CORS finding only potential."""
    report, folder = run
    cors = [f for f in report.findings if f.check_id == "cors.allow_origin"]
    moved = [f.model_copy(update={"status": "potential"}) for f in cors]
    rest = [f for f in report.findings if f.check_id != "cors.allow_origin"]
    return report.model_copy(update={"findings": rest, "potential": [*report.potential, *moved]}), folder, moved[0]


def test_a_challenge_found_by_a_finding_says_so(run) -> None:
    _, found = results(run, challenge("x", CORS))
    assert (found["x"].result, found["x"].found_as, found["x"].human_verdict) == ("found", "finding", False)


def test_a_challenge_found_only_by_a_potential_finding_says_so(run) -> None:
    report, folder, cors = as_potential(run)
    section, found = results((report, folder), challenge("x", CORS))
    assert (found["x"].result, found["x"].found_as, found["x"].human_verdict) == ("found", "potential", False)
    verdict = Verdict(title=cors.title.key, target_path=cors.target_path, verdict="real", note="Checked by hand.")
    decided = Verdicts(run=RUN, decided_by="İdil", date="2026-01-02", verdicts=[verdict])
    section, found = results((report, folder), challenge("x", CORS), verdicts=decided)  # the verdict is used, no error
    assert found["x"].human_verdict is True
    false = Verdicts(run=RUN, decided_by="İdil", date="2026-01-02", verdicts=[verdict.model_copy(update={"verdict": "false_alarm"})])
    assert results((report, folder), challenge("x", CORS), verdicts=false)[1]["x"].human_verdict is False


def test_the_potential_marks_are_shown_in_both_languages(tmp_path: Path, run) -> None:
    report, folder, cors = as_potential(run)
    verdict = Verdict(title=cors.title.key, target_path=cors.target_path, verdict="real", note="Checked by hand.")
    for verdicts, en, tr in (
        (None, "found (as potential; no human verdict yet)", "bulundu (potential olarak; henüz insan hükmü yok)"),
        (Verdicts(run=RUN, decided_by="İdil", date="2026-01-02", verdicts=[verdict]),
         "found (as potential; confirmed by a human verdict)", "bulundu (potential olarak; bir insan hükmüyle doğrulandı)"),
    ):  # fmt: skip
        section, _ = results((report, folder), challenge("x", CORS), verdicts=verdicts)
        files = write_built(report, tmp_path / str(verdicts is None), LANGUAGES, section)
        html = {p.name: p.read_text() for p in files if p.suffix == ".html"}
        assert en in html["report.en.html"] and tr in html["report.tr.html"]


def test_a_verdict_file_can_add_a_fixed_note_but_no_free_text(tmp_path: Path, run) -> None:
    report, folder = run
    note = "ui.accuracy.note.outdated_allowlist_potential"
    section, _ = results(run, verdicts=Verdicts(run=RUN, decided_by="İdil", date="2026-01-02", verdicts=[], notes=[note]))
    assert section.notes == [Message(key=note, params={})] and results(run)[0].notes == []
    files = write_built(report, tmp_path, LANGUAGES, section)
    html = {p.name: p.read_text() for p in files if p.suffix == ".html"}
    assert "the frozen reference ties it to a request" in html["report.en.html"]
    assert "dondurulmuş referans bu görevi bir isteğe bağlıyor" in html["report.tr.html"]
    with pytest.raises(ValueError):
        Verdicts(run=RUN, decided_by="İdil", date="2026-01-02", verdicts=[], notes=["Any text I like."])


def test_a_runtime_route_miss_out_of_scope_is_not_named(run) -> None:
    report, folder = run
    surface = report.attack_surface
    hidden = (report.model_copy(update={"attack_surface": surface.model_copy(update={"not_extractable": [surface.items[0].source[0]]})}), folder)
    section, _ = results(hidden, challenge("x", {"kind": "inventory", "paths": ["/nowhere"]}), challenge("y", {"kind": "inventory", "paths": ["/elsewhere"]}))
    assert section.runtime_routes[0].params["count"] == 2
    section, found = results(hidden, challenge("z", None, {"kind": "inventory", "paths": ["/nowhere"]}))
    assert section.runtime_routes == []  # out of scope: only a first step


def test_run_conditions_are_fixed_texts_in_the_run_information(tmp_path: Path, run) -> None:
    """D38: what a person saw around the run; never free text, shown apart from the evidence."""
    report, _ = run
    keys = ["ui.run_condition.no_route_before", "ui.run_condition.ipv4_checked_after"]
    decided = Verdicts(run=RUN, decided_by="İdil", date="2026-01-02", verdicts=[], conditions=keys)
    section, _ = results(run, verdicts=decided)
    assert [m.key for m in section.conditions] == keys and results(run)[0].conditions == []
    files = write_built(report, tmp_path, LANGUAGES, section)
    html = {p.name: p.read_text() for p in files if p.suffix == ".html"}
    assert "not part of the sealed evidence" in html["report.en.html"]
    assert "IPv6 tablosu taramadan sonra ayrıca kontrol edilmedi" in html["report.tr.html"]
    plain = {p.name: p.read_text() for p in write_built(report, tmp_path / "plain", LANGUAGES, results(run)[0]) if p.suffix == ".html"}
    assert "sealed evidence" not in plain["report.en.html"]
    with pytest.raises(ValueError):
        Verdicts(run=RUN, decided_by="İdil", date="2026-01-02", verdicts=[], conditions=["The network was off."])


def test_network_setup_is_a_run_condition_in_both_languages(tmp_path: Path, run) -> None:
    """The bridged VM is a deviation from the guide's isolation advice; it is said openly, next to the loopback check."""
    report, _ = run
    keys = ["ui.run_condition.bridged_vm", "ui.run_condition.loopback_only"]
    decided = Verdicts(run=RUN, decided_by="İdil", date="2026-01-02", verdicts=[], conditions=keys)
    files = write_built(report, tmp_path, LANGUAGES, results(run, verdicts=decided)[0])
    html = {p.name: p.read_text() for p in files if p.suffix == ".html"}
    assert "bridged adapter" in html["report.en.html"] and "re-checked on 2026-12-18" in html["report.en.html"]
    assert "köprü bağdaştırıcıyla" in html["report.tr.html"] and "127.0.0.1:3000" in html["report.tr.html"]
