"""Tests for the report (R5, D24, D26). Synthetic evidence in a temporary folder; nothing is sent."""

import json
import re
from dataclasses import replace
from html.parser import HTMLParser
from pathlib import Path

import pytest
from test_assessment import HTML, JSON, MAIN, attempt, canaries
from typer.testing import CliRunner

from ghostmap import cli, report as report_package
from ghostmap.checks import run_checks
from ghostmap.checks.base import Response, attempt_response
from ghostmap.evidence import EvidenceWriter
from ghostmap.i18n import LANGUAGES, TranslationError, load
from ghostmap.models import Message
from ghostmap.probe_policy import NOT_APPROVED
from ghostmap.report import ReportError, build, build_report, render, write_report
from ghostmap.report.privacy import PrivacyError, check_data, check_text

RUN = "2026-01-01-test"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl"
ATTACK = "/rest/<script>alert(1)</script>"
MARKERS = ("bodymarker", "headermarker", "titlemarker", "snippetmarker", "indexmarker", "fieldvalue", "S3cretPassw0rd")


def field(name: str, empty: bool = False) -> dict:
    return {"name": name, "types": ["string"], "empty": empty}


def shape(*fields: dict) -> dict:
    return {"fields": list(fields), "fields_truncated": False, "record_count": 1}


def candidate(target: str, category: str = "server_api", **changes) -> dict:
    values = {
        "request_target": target, "category": category, "http_methods": ["GET"], "parametric": False,
        "extraction_confidence": "high", "noise_rule": None, "probe_notes": [],
        "sources": [{"file_url": MAIN, "offset": 7, "line": 1, "snippet": "snippetmarker S3cretPassw0rd"}],
    }  # fmt: skip
    return values | changes


SECRET_HEADERS = [*JSON, ["access-control-allow-origin", "*"], ["x-info", "headermarker"]]
ATTEMPTS = [
    *canaries(),
    attempt("/main.js.map", "source_map", baseline={"level": "exact"}),
    *[attempt("/rest/memories/", headers=SECRET_HEADERS, shape=shape(field("data[].email")), title="titlemarker")] * 2,
    *[attempt(ATTACK, status=500, headers=HTML)] * 2,
]
OTHERS = [
    candidate("/api/Users/{param1}", parametric=True),
    candidate("/rest/once", probe_notes=["x"]),
    candidate("https://other.example/page", "external_url"),
    candidate("/noise", "noise", noise_rule="module_file"),
]


def write(root: Path, attempts=ATTEMPTS, *, run=RUN, kind="trial", baseline="stable", status="completed", matches=True) -> Path:
    """The same files and records as a scan."""
    folder = root / "evidence" / "raw" / run
    with EvidenceWriter(folder) as evidence:
        evidence.append("run_start", {
            "run": run, "kind": kind, "target": "http://127.0.0.1:3000/", "request_budget": 150, "tool_version": "0.1.0",
            "git_commit": "a" * 40, "python_version": "secretpython",
        })  # fmt: skip
        approved = {"requests": [{"request": "/rest/memories/", "reason": "x"}, {"request": ATTACK, "reason": "x"}]}
        evidence.add_artifact("approved_probes.json", approved)
        collection = {"index_status": 200, "index_sha256": "index", "index_headers": HTML, "files": [{"url": MAIN}], "skipped": [1]}
        index_id = evidence.add_artifact("collection.json", collection).evidence_id
        probed = list(dict.fromkeys(a["request_target"] for a in attempts if a["role"] == "probe"))
        routes = [{"file_url": MAIN, "offset": 9, "snippet": "snippetmarker"}]
        evidence.add_artifact("extraction.json", {"candidates": [*map(candidate, probed), *OTHERS], "unextractable": routes})
        evidence.append("manifest_check", {"matches": matches})
        responses = [Response("/", index_id, 200, [("content-type", "text/html")], body=b"indexmarker")]
        ids: dict[str, list[str]] = {}
        for payload in attempts:
            evidence_id = evidence.append("attempt", payload).evidence_id
            if payload["role"] == "probe":
                ids.setdefault(payload["request_target"], []).append(evidence_id)
            responses.append(attempt_response(evidence_id, payload, b"bodymarker"))
        for target in probed:
            seen = {"request_target": target, "status": "probed", "stability": "stable", "matches_default_response": False}
            evidence.append("observation", {**seen, "not_probed_reasons": [], "attempt_ids": ids[target]})
        for item in OTHERS:
            reason = "parametric" if item["parametric"] else "re-approval required"
            seen = {"request_target": item["request_target"], "status": "not_probed", "stability": "none"}
            evidence.append("observation", {**seen, "not_probed_reasons": [reason], "attempt_ids": []})
        evidence.append("baseline_check", {"result": baseline})
        for result in run_checks(responses):
            evidence.append("check", result.model_dump(mode="json"))
        evidence.seal(status, requests_used=9, stop_reason=None)
    return folder


@pytest.fixture
def written(tmp_path: Path) -> dict[str, str]:
    files = write_report(write(tmp_path), tmp_path / "reports")
    return {path.name: path.read_text(encoding="utf-8") for path in files}


class Page(HTMLParser):
    """Tags with attributes, and the visible text."""

    def __init__(self, text: str) -> None:
        super().__init__()
        self.tags: list[tuple[str, dict]] = []
        self.texts: list[str] = []
        self.feed(text)

    def handle_starttag(self, tag, attrs) -> None:
        self.tags.append((tag, dict(attrs)))

    def handle_data(self, data) -> None:
        self.texts.append(data)

    @property
    def text(self) -> str:
        return " ".join(" ".join(self.texts).split())


# --- files and data


def test_files_and_place(tmp_path: Path) -> None:
    files = write_report(write(tmp_path), tmp_path / "reports")
    assert [p.relative_to(tmp_path).as_posix() for p in files] == [
        f"reports/{RUN}/report.json", f"reports/{RUN}/report.en.html", f"reports/{RUN}/report.tr.html",
    ]  # fmt: skip
    assert len(list(files[0].parent.iterdir())) == 3  # no temporary file is left


def test_evidence_is_not_changed_and_an_older_report_is_replaced(tmp_path: Path) -> None:
    folder = write(tmp_path)
    before = {path.name: path.read_bytes() for path in folder.iterdir()}
    first = [path.read_bytes() for path in write_report(folder, tmp_path / "reports")]
    (tmp_path / "reports" / RUN / "report.en.html").write_text("old")
    assert [path.read_bytes() for path in write_report(folder, tmp_path / "reports")] == first
    assert {path.name: path.read_bytes() for path in folder.iterdir()} == before


def test_json_structure(written: dict) -> None:
    data = json.loads(written["report.json"])
    assert list(data) == [
        "schema_version", "run", "evidence", "summary", "findings", "potential", "false_alarms", "passed", "inconclusive",
        "not_applicable", "without_rule", "attack_surface", "limitations",
    ]  # fmt: skip
    assert [f["status"] for f in data["false_alarms"]] == ["false_alarm"]
    assert {f["status"] for f in data["findings"]} == {"finding"}
    impacts = [f["impact"] for f in data["findings"]]
    assert impacts == sorted(impacts, key=["high", "medium", "low"].index) and impacts[0] == "high"
    summary = data["summary"]
    assert summary["findings"] == {level: impacts.count(level) for level in ("high", "medium", "low")}
    assert (summary["false_alarms_avoided"], summary["approved_requests"], summary["approved_requests_probed"]) == (1, 2, 2)
    assert (summary["scripts_read"], summary["candidates"]) == (1, 6)
    assert data["evidence"]["head_hash"] and data["evidence"]["compared_with_external_head"] is False


def test_json_has_keys_and_no_sentences(written: dict) -> None:
    sentences = {text for language in LANGUAGES for text in load(language).messages.values() if " " in text}
    found: list[str] = []

    def walk(value) -> None:
        if isinstance(value, dict):
            [walk(item) for item in value.values()]
        elif isinstance(value, list):
            [walk(item) for item in value]
        elif isinstance(value, str):
            found.append(value)

    walk(json.loads(written["report.json"]))
    assert not sentences & set(found)
    assert [value for value in found if " " in value] == []


def test_external_addresses_and_noise_are_counted_in_html_and_listed_in_json(written: dict) -> None:
    for name in ("report.en.html", "report.tr.html"):
        assert "other.example" not in written[name] and "/noise" not in written[name]
    assert "other.example" in written["report.json"] and "/noise" in written["report.json"]


# --- HTML


@pytest.mark.parametrize("language", LANGUAGES)
def test_html_is_one_offline_file(written: dict, language: str) -> None:
    text = written[f"report.{language}.html"]
    page = Page(text)
    names = {tag for tag, _ in page.tags}
    assert not names & {"script", "link", "img", "iframe", "object", "embed", "form", "base", "video", "audio"}
    for _, attributes in page.tags:
        assert not {name for name in attributes if name.startswith("on") or name in ("src", "srcset", "style", "action")}
    assert [a["href"] for tag, a in page.tags if tag == "a"] == ["report.en.html", "report.tr.html"]
    assert "@import" not in text and "url(" not in text and "@font-face" not in text
    policy = next(a["content"] for tag, a in page.tags if a.get("http-equiv") == "Content-Security-Policy")
    assert policy.startswith("default-src 'none'; style-src 'sha256-") and "unsafe" not in policy


def test_style_hash_fits_the_style(written: dict) -> None:
    import base64
    import hashlib

    text = written["report.en.html"]
    style = text.split("<style>", 1)[1].split("</style>", 1)[0]
    assert f"sha256-{base64.b64encode(hashlib.sha256(style.encode()).digest()).decode()}" in text


@pytest.mark.parametrize(("language", "other"), [("en", "tr"), ("tr", "en")])
def test_language_and_switch(written: dict, language: str, other: str) -> None:
    page = Page(written[f"report.{language}.html"])
    assert next(a for tag, a in page.tags if tag == "html")["lang"] == language
    links = {a["href"]: a.get("aria-current") for tag, a in page.tags if tag == "a"}
    assert links == {f"report.{language}.html": "page", f"report.{other}.html": None}


def test_one_language_has_no_dead_link(tmp_path: Path) -> None:
    files = write_report(write(tmp_path), tmp_path / "reports", ["tr"])
    assert [path.name for path in files] == ["report.json", "report.tr.html"]
    assert "report.en.html" not in files[1].read_text() and "<nav" not in files[1].read_text()


def test_headline_and_sections_in_both_languages(written: dict) -> None:
    total = sum(json.loads(written["report.json"])["summary"]["findings"].values())
    english, turkish = Page(written["report.en.html"]).text, Page(written["report.tr.html"]).text
    assert f"{total} findings, and 1 false alarm we ruled out" in english
    assert f"{total} bulgu ve elediğimiz 1 yanlış alarm" in turkish
    parts = {
        "en": ["Findings", "The ghost that wasn't there", "All checks", "Failed", "Passed", "Could not be judged",
               "Do not apply", "Attack surface found", "Limitations", "Verify the evidence"],
        "tr": ["Bulgular", "Orada olmayan hayalet", "Bütün kontroller", "Başarısız", "Başarılı", "Değerlendirilemeyen",
               "Uygulanamayan", "Keşfedilen saldırı yüzeyi", "Sınırlamalar", "Kanıtı doğrulayın"],
    }  # fmt: skip
    for language, text in (("en", english), ("tr", turkish)):
        positions = [text.index(f" {part} ") for part in parts[language]]
        assert positions == sorted(positions)


def test_findings_show_reasons_rules_and_correction(written: dict) -> None:
    text = Page(written["report.en.html"]).text
    for part in ("User data can be read without logging in", "Why this rating", "T-IMP-1", "Fix:", "Require a session", "E-00"):
        assert part in text


def test_a_draft_notice_is_shown_only_while_the_catalogue_has_one(written: dict) -> None:
    assert "taslaktır" not in written["report.tr.html"]
    report = build.Report.model_validate_json(written["report.json"])
    real = render.load
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(render, "load", lambda language: replace(real(language), notice="Türkçe metinler taslaktır."))
        assert "Türkçe metinler taslaktır." in render.render_html(report, "tr", ["tr"])


def test_values_from_the_server_are_escaped(written: dict) -> None:
    for name in ("report.en.html", "report.tr.html"):
        assert "<script" not in written[name] and "&lt;script&gt;alert(1)&lt;/script&gt;" in written[name]


def test_code_marks_in_a_value_have_no_effect() -> None:
    texts = render._Texts(load("en"))
    found = texts.say("note.fields_filled", fields=["`<b>x`"])
    assert str(found) == "Filled: <code>`&lt;b&gt;x`</code>."
    assert str(render._markup("a < b, `c > d`")) == "a &lt; b, <code>c &gt; d</code>"


@pytest.mark.parametrize(
    ("changes", "key"),
    [
        ({"status": "incomplete"}, "This run did not finish normally (status: incomplete )"),
        ({"baseline": "drift"}, "was not confirmed at the end of the run (result: drift )"),
        ({"matches": False}, "The scripts differ from the approved ones"),
    ],
)
def test_warnings_are_at_the_top(tmp_path: Path, changes: dict, key: str) -> None:
    text = Page(write_report(write(tmp_path, **changes), tmp_path / "reports")[1].read_text()).text
    assert key in text and text.index(key) < text.index("False alarms avoided")


def test_uncertain_problems_are_listed_separately(tmp_path: Path) -> None:
    folder = write(tmp_path, baseline="drift")
    data = build_report(folder)
    assert data.findings == [] and data.potential
    text = Page(write_report(folder, tmp_path / "reports")[1].read_text()).text
    assert "0 findings, and 1 false alarm" in text
    assert "No confirmed finding." in text and "Possible problems, not confirmed" in text


def test_every_reason_and_value_has_a_text() -> None:
    reasons = {
        "category_not_probeable", "parametric", "unresolved", "service_base_not_called", "method_outside_policy",
        "masked_query_value", "redirect_variant_inventory_only", "denylisted", "needs_review", NOT_APPROVED,
        "re_approval_required", "budget_exhausted", "rate_limited", "target_unavailable", "no_baseline",
        "robots_txt_inventory_only",
    }  # fmt: skip
    stored = {key.removeprefix("ui.reason.") for key in load("en").messages if key.startswith("ui.reason.")}
    assert stored == reasons


# --- design


def contrast(first: str, second: str) -> float:
    def light(colour: str) -> float:
        values = [int(colour[i : i + 2], 16) / 255 for i in (1, 3, 5)]
        red, green, blue = (v / 12.92 if v <= 0.04045 else ((v + 0.055) / 1.055) ** 2.4 for v in values)
        return 0.2126 * red + 0.7152 * green + 0.0722 * blue

    high, low = sorted((light(first), light(second)), reverse=True)
    return (high + 0.05) / (low + 0.05)


STYLE = (Path(render.__file__).parent / "style.css").read_text()
COLOURS = dict(re.findall(r"--([a-z0-9-]+): (#[0-9A-F]{6});", STYLE))


def test_contrast_is_at_least_aa() -> None:
    assert round(contrast("#000000", "#FFFFFF"), 1) == 21.0
    pairs = [(c, "paper") for c in ("ink", "ink-2", "ink-3", "high", "medium", "low", "ghost")]
    pairs += [(c, "ghost-bg") for c in ("ink", "ink-2", "ink-3", "ghost")] + [(c, "fix-bg") for c in ("ink", "ink-2", "ink-3")]
    for text, ground in pairs:
        assert contrast(COLOURS[text], COLOURS[ground]) >= 4.5, (text, ground)


def test_design_rules() -> None:
    for forbidden in ("text-transform", "gradient", "shadow", "border-radius", "prefers-color-scheme"):
        assert forbidden not in STYLE
    assert COLOURS["high"] == "#B42318" and COLOURS["ghost-bg"] == "#EEF6F2"
    printed = STYLE.split("@media print", 1)[1]
    assert ".core, .low-list .finding" in printed and "break-inside: avoid" in printed
    colours_outside_the_list = re.sub(r":root \{.*?\}", "", STYLE, flags=re.DOTALL)
    assert not re.search(r"#[0-9a-fA-F]{3,6}\b(?! \{)", colours_outside_the_list)


# --- privacy


def test_no_body_value_or_environment_in_the_report(written: dict) -> None:
    for text in written.values():
        for marker in (*MARKERS, "secretpython", "/home/", "/tmp/"):
            assert marker not in text


@pytest.mark.parametrize("value", [JWT, "person@example.com", "/a?token=abc", "a1" * 16, "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8"])
def test_anything_like_a_secret_stops_the_report(value: str) -> None:
    for data in ({"x": value}, {"x": [{"y": value}]}, {value: 1}):
        with pytest.raises(PrivacyError) as error:
            check_data(data)
        assert value not in str(error.value)


def test_own_hashes_canaries_and_placeholders_are_allowed() -> None:
    check_data({"head_hash": "a1" * 32, "path": "/rest/ghostmap-canary-fc70d48a2f0d3a3c", "t": "https://a.example/?token={dynamic}"})
    with pytest.raises(PrivacyError):
        check_data({"t": "https://a.example/?token={dynamic}x"})


def test_finished_files_are_checked_too() -> None:
    check_text("ok")
    for value in (JWT, "person@example.com"):
        with pytest.raises(PrivacyError):
            check_text(f"<p>{value}</p>")


def test_a_secret_in_the_evidence_gives_no_file_at_all(tmp_path: Path) -> None:
    attempts = [*canaries(), *[attempt("/rest/a?token=S3cret", headers=JSON)] * 2]
    with pytest.raises(PrivacyError):
        write_report(write(tmp_path, attempts), tmp_path / "reports")
    assert not (tmp_path / "reports").exists()


# --- errors


def test_a_secret_that_only_the_finished_file_has_is_found(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(report_package, "render_html", lambda *arguments: "<p>person@example.com</p>")
    with pytest.raises(PrivacyError, match="finished file"):
        write_report(write(tmp_path), tmp_path / "reports")
    assert not (tmp_path / "reports").exists()


def test_missing_translation_gives_no_file_at_all(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real = render.load

    def broken(language):
        catalogue = real(language)
        if language == "tr":
            catalogue.messages.pop("ui.fix")
        return catalogue

    monkeypatch.setattr(render, "load", broken)
    with pytest.raises(TranslationError):
        write_report(write(tmp_path), tmp_path / "reports")
    assert not (tmp_path / "reports").exists()


def test_invalid_evidence_is_refused(tmp_path: Path) -> None:
    folder = write(tmp_path)
    with pytest.raises(ReportError, match="invalid"):
        build_report(folder, expected_head="0" * 64)
    with (folder / "collection.json").open("a") as file:
        file.write(" ")
    with pytest.raises(ReportError, match="invalid"):
        build_report(folder)


def test_evidence_without_checks_is_refused(tmp_path: Path) -> None:
    with EvidenceWriter(tmp_path / "run") as evidence:
        evidence.append("run_start", {"run": RUN})
        evidence.seal("failed", requests_used=0)
    with pytest.raises(ReportError, match="no check results"):
        build_report(tmp_path / "run")


def test_run_name_cannot_leave_the_reports_folder(tmp_path: Path) -> None:
    folder = write(tmp_path)
    records = [json.loads(line) for line in (folder / "evidence.jsonl").read_bytes().splitlines()]
    records[0]["payload"]["run"] = "../../outside"
    with pytest.raises(ReportError, match="run name"):
        report_package.build._run_info(records, None)


# --- command


def test_report_command(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli.make_report, "__defaults__", (None, tmp_path))
    folder = write(tmp_path)
    result = CliRunner().invoke(cli.app, ["report", str(folder), "--lang", "tr"])
    assert result.exit_code == 0 and "report.tr.html" in result.output and "report.en.html" not in result.output
    assert CliRunner().invoke(cli.app, ["report", str(folder), "--expected-head", "0" * 64]).exit_code == 1
    assert CliRunner().invoke(cli.app, ["report", str(tmp_path / "missing")]).exit_code == 1
    assert CliRunner().invoke(cli.app, ["report", str(folder), "--lang", "de"]).exit_code == 2


def test_missing_outside_head_is_a_limitation(written: dict) -> None:
    assert "ui.limit.no_external_head" in {item["key"] for item in json.loads(written["report.json"])["limitations"]}


def test_stored_head_of_an_official_run_is_used(tmp_path: Path) -> None:
    folder = write(tmp_path, kind="official")
    heads = tmp_path / "evidence" / "heads"
    heads.mkdir()
    head = json.loads((folder / "evidence.jsonl").read_bytes().splitlines()[-1])["hash"]
    (heads / f"{RUN}.json").write_text(json.dumps({"head": head}))
    data = json.loads(cli.make_report(folder, ("en",), root=tmp_path)[0].read_text())
    assert data["evidence"]["compared_with_external_head"] is True
    assert "ui.limit.no_external_head" not in {item["key"] for item in data["limitations"]}
    (heads / f"{RUN}.json").write_text(json.dumps({"head": "0" * 64}))
    with pytest.raises(ReportError):
        cli.make_report(folder, ("en",), root=tmp_path)


def test_failed_report_does_not_change_the_result_of_a_scan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    done = cli.ScanResult("completed", tmp_path, "a" * 64, 1, 0, [])
    monkeypatch.setattr(cli, "run_scan", lambda name, official: done)

    def fails(*arguments):
        raise PrivacyError("x")

    monkeypatch.setattr(cli, "make_report", fails)
    result = CliRunner().invoke(cli.app, ["scan", "--name", "trial"])
    assert result.exit_code == 0 and "WARNING: no report was written (PrivacyError)" in result.output


def test_messages_are_the_only_texts(written: dict) -> None:
    """A limitation in the JSON is a key that the HTML translates."""
    item = json.loads(written["report.json"])["limitations"][0]
    assert load("en").text(Message(**item)) in Page(written["report.en.html"]).text


def test_weak_hashing_and_exposed_fields_link_to_each_other(tmp_path: Path) -> None:
    """T-GRP-13: two findings on the same path; each names the other with a working link."""
    password = field("data[].password") | {"shapes": ["hex_hash_md5_like"]}
    fields = shape(field("data[].email") | {"shapes": ["email"]}, password)
    memories = [attempt("/rest/memories/", headers=JSON, shape=fields, title="titlemarker")] * 2
    folder = write(tmp_path, [*canaries(), *memories])
    html = write_report(folder, tmp_path / "reports", ["en"])[1].read_text()
    page = Page(html)
    ids = {attrs["id"] for _, attrs in page.tags if "id" in attrs}
    links = [attrs["href"][1:] for tag, attrs in page.tags if tag == "a" and attrs.get("href", "").startswith("#f-")]
    assert len(links) == 2 and set(links) <= ids
    assert "Weak password hashing" in page.text and "Related finding:" in page.text
    assert "bcrypt, scrypt or Argon2." in page.text


def test_every_finding_has_its_own_anchor(written: dict) -> None:
    """Links between findings (T-GRP-13) need an id on every finding, also in the short list of low findings."""
    articles = [attrs for tag, attrs in Page(written["report.en.html"]).tags if tag == "article"]
    lows = written["report.en.html"].split('class="low-list"', 1)[1]
    assert articles and all(a.get("id", "").startswith("f-") for a in articles)
    assert len({a["id"] for a in articles}) == len(articles)
    assert 'class="finding" id="f-' in lows



@pytest.mark.parametrize("language", ["en", "tr"])
def test_a_general_example_has_its_heading_once(tmp_path: Path, language: str) -> None:
    """T-REM-15 and T-REM-16: "Example:" heads the details; the text below must not repeat it."""
    password = field("data[].password") | {"shapes": ["hex_hash_md5_like"]}
    memories = [attempt("/rest/memories/", headers=JSON, shape=shape(password), title="titlemarker")] * 2
    html = write_report(write(tmp_path, [*canaries(), *memories]), tmp_path / "reports", [language])[1].read_text()
    article = html.split('id="f-finding-weak_password_hashing-title-rest-memories-"', 1)[1].split("</article>", 1)[0]
    fix = article.split('<div class="fix">', 1)[1].split("</div>", 1)[0]
    heading = load(language).messages["ui.fix.example_general"]
    assert Page(fix).text.count(heading) == 1
    assert load(language).messages["ui.fix.example"] not in Page(fix).text  # not an Express example


# --- canaries and derived folders in a finding


REST_CANARY, API_CANARY = "/rest/ghostmap-canary-" + "a" * 16, "/api/ghostmap-canary-" + "b" * 16


def with_paths(tmp_path: Path, deciding: str, targets: list[str], language: str = "en", impact: str = "medium") -> str:
    from ghostmap.report.render import render_html  # noqa: PLC0415

    report = build_report(write(tmp_path))
    finding = report.findings[0]
    paths = [finding.paths[0].model_copy(update={"target_path": target}) for target in targets]
    changed = finding.model_copy(update={"target_path": deciding, "paths": paths, "impact": impact})
    return render_html(report.model_copy(update={"findings": [changed], "potential": []}), language, [language])


@pytest.mark.parametrize(
    ("targets", "en", "tr"),
    [
        ([REST_CANARY, "/dataerasure", API_CANARY], "any unknown /rest or /api path", "bilinmeyen herhangi bir /rest ya da /api yolu"),
        ([REST_CANARY, "/dataerasure"], "any unknown /rest path", "bilinmeyen herhangi bir /rest yolu"),
    ],
)  # fmt: skip
def test_a_canary_is_not_shown_as_the_main_path(tmp_path: Path, targets: list[str], en: str, tr: str) -> None:
    html = with_paths(tmp_path, REST_CANARY, targets)
    core = Page(html.split('<div class="core">', 1)[1].split("</div>", 1)[0]).text
    assert en in core and "ghostmap-canary" not in core
    assert tr in Page(with_paths(tmp_path / "tr", REST_CANARY, targets, "tr").split('<div class="core">', 1)[1]).text


def test_real_paths_come_first_and_canaries_are_tagged(tmp_path: Path) -> None:
    html = with_paths(tmp_path, REST_CANARY, [REST_CANARY, API_CANARY, "/dataerasure", "/rest/order-history"])
    rows = Page(html.split("<tbody>", 1)[1].split("</tbody>", 1)[0]).text
    assert rows.index("/dataerasure") < rows.index("/rest/order-history") < rows.index("/rest/ghostmap-canary")
    assert rows.count("canary ") >= 2 and rows.index("/rest/ghostmap-canary") < rows.index("/api/ghostmap-canary")


def test_a_low_finding_on_canaries_names_the_unknown_path_in_its_line(tmp_path: Path) -> None:
    html = with_paths(tmp_path, REST_CANARY, [REST_CANARY], impact="low")
    line = Page(html.split('<summary class="line">', 1)[1].split("</summary>", 1)[0]).text
    assert "any unknown /rest path" in line and "ghostmap-canary" not in line


def test_a_real_main_path_is_shown_as_it_is(tmp_path: Path) -> None:
    html = with_paths(tmp_path, "/dataerasure", ["/dataerasure", REST_CANARY])
    assert "any unknown" not in Page(html.split('<div class="core">', 1)[1].split("</div>", 1)[0]).text


def test_a_derived_folder_names_the_file_it_comes_from(tmp_path: Path) -> None:
    from ghostmap.extractor import PARENT_PATTERN, derived_from  # noqa: PLC0415

    place = {"file_url": MAIN, "offset": 85644}
    candidates = [
        {"request_target": "/ftp/", "sources": [place | {"pattern": PARENT_PATTERN}]},  # not its own origin
        {"request_target": "/ftp/legal.md", "sources": [place | {"pattern": "H_href_relative"}]},
        {"request_target": "/other/legal.md", "sources": [place]},
    ]
    assert derived_from("/ftp/", candidates[0]["sources"][0], candidates) == "/ftp/legal.md"
    assert derived_from("/ftp/legal.md", candidates[1]["sources"][0], candidates) is None  # not derived
    assert derived_from("/ftp/", place | {"pattern": "H_href"}, candidates) is None  # found in the code itself
    assert derived_from("/ftp/", place | {"pattern": PARENT_PATTERN, "offset": 1}, candidates) is None  # another place
    from ghostmap.report.render import render_html  # noqa: PLC0415

    report = build_report(write(tmp_path))
    source = report.findings[0].source[0].model_copy(update={"derived_from": "/ftp/legal.md"})
    finding = report.findings[0].model_copy(update={"source": [source]})
    page = report.model_copy(update={"findings": [finding]})
    assert "derived from <code>/ftp/legal.md</code> (<code>main.js:7</code>)" in render_html(page, "en", ["en"])
    assert "türetildiği dosya: <code>/ftp/legal.md</code> (<code>main.js:7</code>)" in render_html(page, "tr", ["tr"])
    assert "derived_from" not in source.model_copy(update={"derived_from": None}).model_dump_json()


@pytest.mark.parametrize(
    ("update", "en", "tr"),
    [
        ({"document": "RFC 9116"}, "standard path: <code>RFC 9116</code>", "standart yol: <code>RFC 9116</code>"),
        ({"robots_line": 3}, "robots.txt line 3", "robots.txt, satır 3"),
    ],
)
def test_a_source_outside_the_javascript_is_named(tmp_path: Path, update: dict, en: str, tr: str) -> None:
    """D36: a standard path names its document, a robots.txt path its line; never a place in a script."""
    from ghostmap.report.render import render_html  # noqa: PLC0415

    report = build_report(write(tmp_path))
    source = report.findings[0].source[0].model_copy(update=update)
    page = report.model_copy(update={"findings": [report.findings[0].model_copy(update={"source": [source]})]})
    english, turkish = render_html(page, "en", ["en"]), render_html(page, "tr", ["tr"])
    assert en in english and tr in turkish and "main.js:7" not in english.split("Found in the JavaScript at", 1)[1][:300]


def test_routes_built_at_runtime_are_named_as_a_limitation(tmp_path: Path) -> None:
    """D37: shown only when the code has a route whose path could not be read."""
    from ghostmap.report.build import _limitations

    report = build_report(write(tmp_path))
    keys = [m.key for m in report.limitations]
    assert "ui.limit.runtime_routes" in keys and keys.index("ui.limit.runtime_routes") > keys.index("ui.limit.not_extractable")
    surface = report.attack_surface.model_copy(update={"not_extractable": []})
    assert "ui.limit.runtime_routes" not in [m.key for m in _limitations(surface, 0, report.evidence)]
