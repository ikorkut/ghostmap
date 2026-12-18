"""Tests for the standard paths and robots.txt (D36). No network: respx only."""

import hashlib
import json
from pathlib import Path

import pytest
import respx

from ghostmap.models import Candidate, ExtractionResult, ExtractionStats, SourceRef
from ghostmap.standard_paths import (
    MAX_ROBOTS_BYTES,
    MAX_ROBOTS_PATHS,
    ROBOTS_BLOCK,
    STANDARD_PATHS,
    is_robots,
    robots_paths,
    source_kind,
    with_standard_paths,
)

BASE = "http://127.0.0.1:3000"
ROBOTS_URL = BASE + "/robots.txt"


def targets(body: bytes) -> list[str]:
    return [c.request_target for c in robots_paths(body, ROBOTS_URL)]


def test_the_fixed_list() -> None:
    assert [e.path for e in STANDARD_PATHS] == [
        "/.well-known/security.txt", "/.well-known/csaf/provider-metadata.json", "/metrics", "/robots.txt",
    ]  # fmt: skip
    assert all(e.document and e.reason for e in STANDARD_PATHS)


def test_allow_and_disallow_paths_with_line_and_place() -> None:
    body = b"# comment\nUser-agent: *\nDisallow: /ftp\nallow:/public/  # open\n\nUser-agent: other\nDISALLOW : /admin\n"
    found = robots_paths(body, ROBOTS_URL)
    assert [c.request_target for c in found] == ["/ftp", "/public/", "/admin"]
    first = found[0].sources[0]
    assert (first.line, first.file_url, first.pattern) == (3, ROBOTS_URL, "R_robots_txt")
    assert body[first.offset :].startswith(b"/ftp")
    assert all(c.policy_blocks == [ROBOTS_BLOCK] and not c.probe_eligible for c in found)
    assert all(ROBOTS_BLOCK in c.probe_block_reasons for c in found)


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        (b"Disallow:\n", []),  # empty: allows everything
        (b"Disallow: *.bak\n", []),  # not a path of this site
        (b"Disallow: https://other.example/x\n", []),
        (b"Sitemap: http://127.0.0.1:3000/sitemap.xml\n", []),
        (b"Disallow: /*.php$\n", ["/*.php$"]),  # wildcards stay as written (RFC 9309, 2.2.3)
        (b"Disallow: /a\r\nDisallow: /b\r\n", ["/a", "/b"]),
        (b"Disallow: /a\nDisallow: /a\n", ["/a"]),  # once, at its first line
        (b"Disallow: /secret-names/\n", ["/secret-names/"]),  # names are shown (D31)
    ],
)
def test_what_counts_as_a_path(body: bytes, expected: list[str]) -> None:
    assert targets(body) == expected


def test_a_repeated_path_keeps_its_first_line() -> None:
    assert [c.sources[0].line for c in robots_paths(b"Disallow: /a\nAllow: /b\nDisallow: /a\n", ROBOTS_URL)] == [1, 2]


def test_query_values_are_masked_like_everywhere_else() -> None:
    token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJlc2lnbmF0dXJl"
    found = robots_paths(f"Disallow: /x?token={token}&page=2\n".encode(), ROBOTS_URL)
    assert found[0].request_target == "/x?token=<redacted>&page=2"
    assert token not in found[0].model_dump_json()


def test_size_and_count_limits() -> None:
    assert len(targets(b"".join(b"Disallow: /p%d\n" % n for n in range(MAX_ROBOTS_PATHS + 50)))) == MAX_ROBOTS_PATHS
    late = b"#" * MAX_ROBOTS_BYTES + b"\nDisallow: /late\n"
    assert targets(late) == []


@pytest.mark.parametrize(
    ("target", "content_type", "result"),
    [("/robots.txt", "text/plain; charset=utf-8", True), ("/robots.txt", "text/html", False), ("/x/robots.txt", "text/plain", False)],
)
def test_is_robots(target: str, content_type: str, result: bool) -> None:
    assert is_robots(target, content_type) is result


def source(pattern: str = "H_href") -> SourceRef:
    return SourceRef(file_url=BASE + "/main.js", offset=1, line=1, column=1, pattern=pattern, snippet="s")


def test_standard_paths_are_added_and_a_known_path_keeps_its_sources() -> None:
    known = Candidate(path="/metrics", category="server_page", parametric=False, extraction_confidence="medium", sources=[source()])
    extraction = ExtractionResult(candidates=[known], unextractable=[], stats=ExtractionStats(files_scanned=1, expressions_read=0, expressions_unreadable=0))
    found = {c.request_target: c for c in with_standard_paths(extraction, BASE + "/").candidates}
    assert set(found) == {e.path for e in STANDARD_PATHS}
    assert [s.pattern for s in found["/metrics"].sources] == ["H_href", "S_standard_path"]
    assert [source_kind(s.model_dump()) for s in found["/.well-known/security.txt"].sources] == [{"document": "RFC 9116"}]
    assert source_kind(robots_paths(b"Disallow: /a\n", ROBOTS_URL)[0].sources[0].model_dump()) == {"robots_line": 1}
    assert source_kind(source().model_dump()) == {}


# --- in a scan


def scan(tmp_path: Path, standard: list[str], robots_status: int = 200):
    from ghostmap.cli import run_scan
    from ghostmap.http import GhostMapClient
    from ghostmap.report import build_report
    from ghostmap.scope import RateLimiter, RequestBudget, ScopeGuard

    script = b"[`href`,`ftp/legal.md`]"
    reasons = {e.path: e.reason for e in STANDARD_PATHS}
    policy = {
        "approved_by": "Tester", "approved_on": "2026-01-01",
        "files": [{"url": BASE + "/main.js", "sha256": hashlib.sha256(script).hexdigest()}],
        "requests": [{"request": "/ftp/legal.md", "reason": "t"}],
        "standard_requests": [{"request": path, "reason": reasons[path]} for path in standard],
    }  # fmt: skip
    (tmp_path / "policy").mkdir()
    (tmp_path / "policy" / "approved_probes.json").write_text(json.dumps(policy))
    client = GhostMapClient(guard=ScopeGuard(budget=RequestBudget(150), rate_limiter=RateLimiter(delay=0)))
    robots = b"User-agent: *\nDisallow: /ftp\nDisallow: /hidden-admin\nDisallow: /x?key=abc\n"
    with respx.mock(assert_all_called=False) as router:
        router.get(BASE + "/").respond(200, headers={"Content-Type": "text/html"}, content=b'<script src="main.js"></script>')
        router.get(BASE + "/main.js").respond(200, headers={"Content-Type": "text/javascript"}, content=script)
        router.get(BASE + "/robots.txt").respond(robots_status, headers={"Content-Type": "text/plain"}, content=robots)
        router.get(BASE + "/metrics").respond(200, headers={"Content-Type": "text/plain"}, text="process_cpu_seconds_total 1")
        router.route(host="127.0.0.1", port=3000).respond(404, text="nothing here")
        folder = run_scan("trial", root=tmp_path, client=client).folder
        sent = [call.request.url.path for call in router.calls]
    return build_report(folder), sent, folder


def test_only_approved_standard_paths_are_requested_and_robots_paths_never(tmp_path: Path) -> None:
    report, sent, folder = scan(tmp_path, ["/metrics", "/robots.txt"])
    assert "/metrics" in sent and "/robots.txt" in sent
    assert not {"/.well-known/security.txt", "/.well-known/csaf/provider-metadata.json"} & set(sent)  # not approved
    assert not {"/hidden-admin", "/x", "/ftp"} & set(sent)  # named in robots.txt: never requested
    assert "/.well-known/" not in {i.request_target for i in report.attack_surface.items}  # no folder from a standard path
    items = {i.request_target: i for i in report.attack_surface.items}
    assert items["/hidden-admin"].not_probed_reasons == [ROBOTS_BLOCK] and not items["/hidden-admin"].probed
    assert items["/hidden-admin"].source[0].robots_line == 3
    assert items["/metrics"].probed and items["/metrics"].source[0].document == "Prometheus"
    assert items["/.well-known/security.txt"].not_probed_reasons == ["not_approved"]
    assert (folder / "robots.json").exists() and report.summary.approved_requests == 3
    metrics = [p for f in [*report.findings, *report.potential] for p in f.paths if p.target_path == "/metrics"]
    assert metrics and all(p.source[0].document == "Prometheus" for p in metrics)  # also in the judged paths


def test_without_an_approved_robots_txt_there_is_no_robots_record(tmp_path: Path) -> None:
    report, sent, folder = scan(tmp_path, ["/metrics"])
    assert "/robots.txt" not in sent and not (folder / "robots.json").exists()
    assert "/hidden-admin" not in {i.request_target for i in report.attack_surface.items}


def test_a_robots_txt_that_is_not_found_names_no_paths(tmp_path: Path) -> None:
    report, sent, folder = scan(tmp_path, ["/robots.txt"], robots_status=404)
    assert "/robots.txt" in sent and not (folder / "robots.json").exists()
