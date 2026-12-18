"""Directory listing check (step 4(a), D29, D33). Synthetic pages only; listed files are never requested."""

import hashlib
import json
from pathlib import Path

import pytest
import respx

from ghostmap.checks import run_checks
from ghostmap.checks.base import Response
from ghostmap.checks.disclosure import MAX_LISTED_NAMES, is_sensitive_looking, listed_names

HTML = [("Content-Type", "text/html; charset=utf-8")]
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJsaXN0In0.bGlzdHNpZ25hdHVyZQ"

EXPRESS = """<!DOCTYPE html><html><head><title>listing directory /ftp/</title></head><body>
<ul id="files"><li><a href="/" class="icon icon-directory" title="..">..</a></li>
<li><a href="/ftp/quarantine" title="quarantine">quarantine</a></li>
<li><a href="/ftp/acquisitions.md" title="acquisitions.md">acquisitions.md</a></li>
<li><a href="/ftp/coupons_2013.md.bak" title="coupons_2013.md.bak">coupons_2013.md.bak</a></li>
<li><a href="/ftp/incident-support.kdbx">incident-support.kdbx</a></li>
<li><a href="/ftp/legal.md">legal.md</a></li></ul></body></html>"""
NGINX = """<html><head><title>Index of /backup/</title></head><body><h1>Index of /backup/</h1><hr><pre>
<a href="../">../</a>
<a href="old/">old/</a>
<a href="site.tar.gz">site.tar.gz</a>
<a href="db%20dump.sql">db dump.sql</a>
</pre></body></html>"""
APACHE = """<html><head><title>Index of /files</title></head><body><h1>Index of /files</h1>
<table><tr><th><a href="?C=N;O=D">Name</a></th><th><a href="?C=M;O=A">Last modified</a></th></tr>
<tr><td><a href="/">Parent Directory</a></td></tr>
<tr><td><a href="readme.txt">readme.txt</a></td></tr>
<tr><td><a href="private.key">private.key</a></td></tr></table></body></html>"""


def page(target: str, body: str, status: int = 200, headers=HTML, **other) -> Response:
    return Response(target, "E-1", status, headers, body=body.encode(), **other)


def listing(response: Response):
    (result,) = [r for r in run_checks([response]) if r.check_id == "disclosure.directory_listing"]
    return result


def entries(result) -> list[tuple[str, str]]:
    return [(n.params["name"], n.key.rsplit(".", 1)[1]) for n in result.notes if n.key.startswith("note.listing_entry.")]


def test_express_serve_index() -> None:
    result = listing(page("/ftp/", EXPRESS))
    assert (result.outcome, result.message.key) == ("issue", "check.disclosure.directory_listing")
    assert entries(result) == [
        ("quarantine", "plain"), ("acquisitions.md", "plain"), ("coupons_2013.md.bak", "sensitive_looking"),
        ("incident-support.kdbx", "sensitive_looking"), ("legal.md", "plain"),
    ]  # fmt: skip
    count = next(n for n in result.notes if n.key == "note.listing_count")
    assert count.params == {"count": 5, "sensitive": 2}


def test_nginx_autoindex() -> None:
    assert entries(listing(page("/backup/", NGINX))) == [
        ("old/", "plain"), ("site.tar.gz", "plain"), ("db dump.sql", "sensitive_looking")
    ]  # fmt: skip


def test_apache_indexes_without_sort_links_or_parent() -> None:
    assert entries(listing(page("/files", APACHE))) == [("readme.txt", "plain"), ("private.key", "sensitive_looking")]


@pytest.mark.parametrize(
    ("target", "body", "options"),
    [
        ("/ftp/", EXPRESS.replace("listing directory /ftp/", "Files"), {}),  # links, but not a listing title
        ("/ftp/", "<title>Index of /ftp/</title><a href='/elsewhere/a.md'>a</a>", {}),  # title, no children
        ("/ftp/", "<title>Index of /ftp/</title><a href='https://other.example/ftp/a.md'>a</a>", {}),
        ("/ftp/", "<title>Index of /ftp/ and more words</title><a href='a.md'>a</a>", {}),
        ("/docs/", "<title>About the index of /docs/ pages</title><a href='a.md'>a</a>", {}),
    ],
)
def test_near_misses_are_not_a_listing(target: str, body: str, options: dict) -> None:
    assert listing(page(target, body, **options)).outcome == "pass"


@pytest.mark.parametrize(
    "response",
    [
        page("/ftp/", EXPRESS, is_default=True),  # the server's answer to unknown paths
        page("/ftp/", EXPRESS, status=404),
        page("/ftp/", EXPRESS, headers=[("Content-Type", "application/json")]),
        page("/ftp/", EXPRESS, role="canary"),
    ],
)
def test_only_real_html_answers_are_judged(response: Response) -> None:
    assert listing(response).outcome == "inconclusive"  # nothing suitable to judge


def test_a_secret_in_a_name_is_masked_and_the_rest_stays() -> None:
    body = f"<title>Index of /keys/</title><a href='token-{JWT}.txt'>x</a><a href='notes.txt'>n</a>"
    names = [name for name, _ in entries(listing(page("/keys/", body)))]
    assert JWT not in " ".join(names) and names[0].startswith("token-") and names[0].endswith(".txt")
    assert names[1] == "notes.txt"


def test_long_listings_are_cut_and_say_so() -> None:
    links = "".join(f"<a href='f{n}.md'>f</a>" for n in range(MAX_LISTED_NAMES + 5))
    result = listing(page("/many/", f"<title>Index of /many/</title>{links}"))
    assert len(entries(result)) == MAX_LISTED_NAMES
    assert next(n for n in result.notes if n.key == "note.listing_more").params == {"count": 5}
    assert next(n for n in result.notes if n.key == "note.listing_count").params["count"] == MAX_LISTED_NAMES + 5


@pytest.mark.parametrize(
    ("name", "looks"),
    [("a.BAK", True), ("site.pem", True), (".env", True), ("app.log", True), ("data.db", True), ("dump.sql", True),
     ("Backup-2020.zip", True), ("passwords.txt", True), ("secret/", True), ("my-private.txt", True),
     ("credentials.json", True), ("legal.md", False), ("logo.png", False), ("key-notes.md", False), ("database.md", False)],
)  # fmt: skip
def test_sensitive_looking_marks_names(name: str, looks: bool) -> None:
    assert is_sensitive_looking(name) is looks


def test_children_only_once_and_one_level() -> None:
    links = ["a.md", "./a.md", "/f/a.md", "sub/", "sub/deeper.md", "../up.md", "?C=N", "#top", "mailto:x@y.z"]
    assert listed_names("/f/", links) == ["a.md", "sub/"]
    assert listed_names("/f/", ["?C=N;O=D", "b.md?download=1", "b.md"]) == ["b.md"]  # a query is not part of the name


# --- in a scan: the names are evidence, the files are never requested (D29)

BASE = "http://127.0.0.1:3000"


def test_listed_files_are_never_requested_and_are_reported(tmp_path: Path) -> None:
    from ghostmap.cli import run_scan
    from ghostmap.http import GhostMapClient
    from ghostmap.report import build_report, write_built
    from ghostmap.scope import RateLimiter, RequestBudget, ScopeGuard

    script = b"[`href`,`ftp/legal.md`]"
    policy = {
        "approved_by": "Tester", "approved_on": "2026-01-01",
        "files": [{"url": BASE + "/main.js", "sha256": hashlib.sha256(script).hexdigest()}],
        "requests": [{"request": "/ftp/legal.md", "reason": "t"}, {"request": "/ftp/", "reason": "t"}],
    }  # fmt: skip
    (tmp_path / "policy").mkdir()
    (tmp_path / "policy" / "approved_probes.json").write_text(json.dumps(policy))
    client = GhostMapClient(guard=ScopeGuard(budget=RequestBudget(150), rate_limiter=RateLimiter(delay=0)))
    with respx.mock(assert_all_called=False) as router:
        router.get(BASE + "/").respond(200, headers={"Content-Type": "text/html"}, content=b'<script src="main.js"></script>')
        router.get(BASE + "/main.js").respond(200, headers={"Content-Type": "text/javascript"}, content=script)
        router.get(BASE + "/ftp/").respond(200, headers={"Content-Type": "text/html"}, text=EXPRESS)
        router.get(BASE + "/ftp/legal.md").respond(200, headers={"Content-Type": "text/markdown"}, text="# terms")
        router.route(host="127.0.0.1", port=3000).respond(404, text="nothing here")
        folder = run_scan("trial", root=tmp_path, client=client).folder
        sent = {call.request.url.path for call in router.calls}
    assert "/ftp/" in sent and "/ftp/legal.md" in sent  # both approved
    assert not sent & {"/ftp/acquisitions.md", "/ftp/coupons_2013.md.bak", "/ftp/incident-support.kdbx", "/ftp/quarantine"}
    report = build_report(folder)
    assert not [n for n in report.without_rule if n.check_id == "disclosure.directory_listing"]
    (listed,) = [f for f in [*report.findings, *report.potential] if f.check_id == "disclosure.directory_listing"]
    assert [s.derived_from for s in listed.source] == ["/ftp/legal.md"]  # D30, shown as "derived from"
    (folder,) = [i for i in report.attack_surface.items if i.request_target == "/ftp/"]
    assert [s.derived_from for s in folder.source] == ["/ftp/legal.md"]
    assert listed.target_path == "/ftp/" and any(m.params.get("name") == "acquisitions.md" for m in listed.evidence_summary)
    # T-IMP-43: .bak and .kdbx look sensitive. One attempt only, so potential (T-STAT-2) with the D29 note.
    assert listed.impact == "high" and "T-IMP-43" in listed.rule_ids and listed.remediation == ["T-REM-15"]
    assert "status.contents_not_requested" in [m.key for m in listed.rationale.status]
    html = {p.name: p.read_text() for p in write_built(report, tmp_path / "out", ["en", "tr"]) if p.suffix == ".html"}
    assert "<code>coupons_2013.md.bak</code>" in html["report.en.html"] and "looks sensitive" in html["report.en.html"]
    assert "hassas görünüyor" in html["report.tr.html"]
