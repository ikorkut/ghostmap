"""Tests for ``ghostmap scan`` and ``ghostmap verify`` (D19). Synthetic server, temporary project folder."""

import getpass
import hashlib
import json
import platform
from pathlib import Path

import httpx
import pytest
import respx
from typer.testing import CliRunner

from ghostmap import cli
from ghostmap.cli import ScanRefusedError, ScanResult, git_state, has_default_route, run_scan
from ghostmap.evidence import verify
from ghostmap.http import GhostMapClient
from ghostmap.scope import RateLimiter, RequestBudget, ScopeGuard

BASE = "http://127.0.0.1:3000"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl"
# The secret is inside the short stored snippet, "scriptmarker" is outside of it.
MAIN_JS = (f"this.http.get(`/rest/a`);this.http.get(`/rest/new`);y=`{JWT}`;" + " " * 300 + "x=`scriptmarker`").encode()
INDEX = b'<title>Shop</title><script src="main.js"></script>indexmarker'


def make_client(budget: int = 150) -> GhostMapClient:
    return GhostMapClient(guard=ScopeGuard(budget=RequestBudget(budget), rate_limiter=RateLimiter(delay=0)))


@pytest.fixture
def project(tmp_path: Path) -> Path:
    write_policy(tmp_path, MAIN_JS)
    return tmp_path


def write_policy(root: Path, script: bytes) -> None:
    content = {
        "approved_by": "Tester",
        "approved_on": "2026-01-01",
        "files": [{"url": BASE + "/main.js", "sha256": hashlib.sha256(script).hexdigest()}],
        "requests": [{"request": "/rest/a", "reason": "test"}],
    }
    (root / "policy").mkdir(exist_ok=True)
    (root / "policy" / "approved_probes.json").write_text(json.dumps(content), encoding="utf-8")


@pytest.fixture
def server():
    with respx.mock(assert_all_called=False) as router:
        router.get(BASE + "/").respond(200, headers={"Content-Type": "text/html"}, content=INDEX)
        router.get(BASE + "/main.js").respond(200, headers={"Content-Type": "text/javascript"}, content=MAIN_JS)
        router.get(BASE + "/rest/a").respond(
            200,
            headers={"Set-Cookie": "sid=cookiemarker; HttpOnly", "X-Info": f"person@example.com {JWT}"},
            json={"name": "bodymarker"},
        )
        router.route(host="127.0.0.1", port=3000).respond(404, text="nothing here")
        yield router


def records_of(folder: Path) -> list[dict]:
    return [json.loads(line) for line in (folder / "evidence.jsonl").read_bytes().splitlines()]


# --- a complete run


def test_complete_scan_is_valid_evidence(project: Path, server) -> None:
    result = run_scan("trial", root=project, client=make_client())
    assert (result.status, result.late_redactions, result.warnings) == ("completed", 0, [])
    checked = verify(result.folder, expected_head=result.head)
    assert (checked.status, checked.problems, checked.warnings) == ("valid", [], [])
    assert {path.name for path in result.folder.iterdir()} == {
        "evidence.jsonl", "collection.json", "extraction.json", "approved_probes.json",
    }
    assert result.folder.parent == project / "evidence" / "raw"
    assert result.folder.name.endswith("-trial")


def test_record_order_and_one_attempt_per_request(project: Path, server) -> None:
    result = run_scan("trial", root=project, client=make_client())
    records = records_of(result.folder)
    order = list(dict.fromkeys(record["type"] for record in records))
    assert order == ["run_start", "artifact", "manifest_check", "attempt", "observation", "baseline_check", "check", "run_end"]
    roles = [record["payload"]["role"] for record in records if record["type"] == "attempt"]
    assert roles == ["opening_canary"] * 6 + ["source_map"] + ["probe"] * 2 + ["closing_canary"] * 3
    assert result.requests_used == len(server.calls) == 2 + len(roles)  # index and main.js


def test_observation_refers_to_its_attempts(project: Path, server) -> None:
    records = records_of(run_scan("trial", root=project, client=make_client()).folder)
    by_target = {r["payload"]["request_target"]: r["payload"] for r in records if r["type"] == "observation"}
    by_id = {r["evidence_id"]: r["payload"] for r in records if r["type"] == "attempt"}
    assert [by_id[i]["request_target"] for i in by_target["/rest/a"]["attempt_ids"]] == ["/rest/a", "/rest/a"]
    assert by_target["/rest/new"]["attempt_ids"] == []
    assert by_target["/rest/new"]["not_probed_reasons"] == ["not_approved"]


def test_checks_use_received_responses_and_point_to_them(project: Path, server) -> None:
    records = records_of(run_scan("trial", root=project, client=make_client()).folder)
    artifact = next(r["evidence_id"] for r in records if r["payload"].get("name") == "collection.json")
    attempts = [r["evidence_id"] for r in records if r["type"] == "attempt" and r["payload"]["request_target"] == "/rest/a"]
    checks = {r["payload"]["check_id"]: r["payload"] for r in records if r["type"] == "check"}
    assert (checks["csp.present"]["outcome"], checks["csp.present"]["affected"]) == ("issue", ["/"])
    assert checks["csp.present"]["evidence_ids"] == [artifact]
    assert checks["cookies.httponly"]["evidence_ids"] == attempts
    # The source map address returned the default response (404), so it gives no result.
    assert checks["headers.nosniff"]["affected"] == ["/", "/rest/a"]


def test_error_pages_of_canaries_are_examined_but_not_stored(project: Path, server) -> None:
    trace = "<li>at f (/srv/pathmarker/a.js:1:2)</li><li>at g (/srv/pathmarker/b.js:3:4)</li>"
    server.route(host="127.0.0.1", port=3000, path__startswith="/rest/ghostmap-canary").respond(500, html=trace)
    server.routes._routes.insert(0, server.routes._routes.pop())  # before the general 404 route
    folder = run_scan("trial", root=project, client=make_client()).folder
    records = records_of(folder)
    canaries = {
        r["evidence_id"] for r in records
        if r["type"] == "attempt" and r["payload"]["request_target"].startswith("/rest/ghostmap-canary")
    }
    (found,) = [
        r["payload"] for r in records
        if r["type"] == "check" and r["payload"]["check_id"] == "disclosure.stack_trace" and r["payload"]["outcome"] == "issue"
    ]
    assert set(found["evidence_ids"]) <= canaries and len(found["evidence_ids"]) >= 2
    assert "pathmarker" not in (folder / "evidence.jsonl").read_text()


def test_scan_never_infers_index_headers(project: Path, server) -> None:
    folder = run_scan("trial", root=project, client=make_client()).folder
    assert "inferred" not in (folder / "evidence.jsonl").read_text()


def test_no_secret_body_or_personal_data_in_any_file(project: Path, server) -> None:
    folder = run_scan("trial", root=project, client=make_client()).folder
    content = b"".join(path.read_bytes() for path in folder.iterdir()).decode()
    for marker in (JWT, "person@example.com", "cookiemarker", "bodymarker", "indexmarker", "scriptmarker", str(project), platform.node()):
        assert marker not in content
    assert '"sid=<redacted>; HttpOnly"' in content


def test_metadata_has_only_the_listed_fields(project: Path, server) -> None:
    metadata = records_of(run_scan("trial", root=project, client=make_client()).folder)[0]["payload"]
    assert set(metadata) == {
        "run", "kind", "target", "request_budget", "tool_version", "python_version", "git_commit", "git_clean",
        "default_route_present", "approved_probes_sha256",
    }
    assert metadata["target"] == BASE + "/"
    assert getpass.getuser() not in json.dumps({k: v for k, v in metadata.items() if k != "run"})


def test_late_redaction_is_a_visible_warning(project: Path, server, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("ghostmap.prober.mask_headers", lambda headers: headers)  # break the first layer
    result = run_scan("trial", root=project, client=make_client())
    warning = "2 records required late redaction – an earlier masking layer missed something"
    assert result.warnings == [warning]
    assert warning in verify(result.folder).warnings
    assert JWT not in (result.folder / "evidence.jsonl").read_text()


# --- runs that end differently


def test_changed_script_needs_new_approval(project: Path, server) -> None:
    write_policy(project, b"other")
    result = run_scan("trial", root=project, client=make_client())
    assert (result.status, result.requests_used) == ("re-approval required", 2)
    check = next(r["payload"] for r in records_of(result.folder) if r["type"] == "manifest_check")
    assert check == {"matches": False, "differences": [f"changed: {BASE}/main.js"]}
    assert verify(result.folder).status == "valid"


def test_one_budget_for_the_whole_run(project: Path, server) -> None:
    result = run_scan("trial", root=project, client=make_client(budget=13))
    assert (result.status, result.requests_used) == ("incomplete", 13)
    assert verify(result.folder).status == "valid"


def test_ctrl_c_seals_the_run_as_aborted(project: Path, server) -> None:
    def interrupt(_: httpx.Request) -> httpx.Response:
        raise KeyboardInterrupt

    server.get(BASE + "/rest/a").mock(side_effect=interrupt)
    result = run_scan("trial", root=project, client=make_client())
    assert result.status == "aborted"
    checked = verify(result.folder)
    assert checked.status == "valid"
    assert sum(r["type"] == "attempt" for r in records_of(result.folder)) == 7  # what was seen before is kept


def test_unreachable_target_is_a_sealed_failure(project: Path, server) -> None:
    server.get(BASE + "/").mock(side_effect=httpx.ConnectError("refused"))
    result = run_scan("trial", root=project, client=make_client())
    assert result.status == "failed" and result.error
    assert verify(result.folder).status == "valid"


def test_unexpected_error_stores_only_its_type(project: Path, server, monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*_: object) -> None:
        raise RuntimeError("bodymarker /home/somebody")

    monkeypatch.setattr(cli, "extract", fail)
    result = run_scan("trial", root=project, client=make_client())
    assert (result.status, result.error) == ("failed", "RuntimeError")
    assert "somebody" not in (result.folder / "evidence.jsonl").read_text()


# --- refused before the first request


@pytest.mark.parametrize("name", ["", "../x", "a/b", "Trial", "a b", "-a", "a--b", "a\n", "x" * 41])
def test_invalid_names_send_nothing(project: Path, server, name: str) -> None:
    with pytest.raises(ScanRefusedError):
        run_scan(name, root=project, client=make_client())
    assert len(server.calls) == 0
    assert not (project / "evidence").exists()


def test_existing_folder_sends_nothing(project: Path, server) -> None:
    run_scan("trial", root=project, client=make_client())
    sent = len(server.calls)
    with pytest.raises(ScanRefusedError, match="already exists"):
        run_scan("trial", root=project, client=make_client())
    assert len(server.calls) == sent


@pytest.mark.parametrize("content", [None, "{broken", "{}"])
def test_missing_or_invalid_approval_sends_nothing(project: Path, server, content: str | None) -> None:
    policy = project / "policy" / "approved_probes.json"
    policy.unlink() if content is None else policy.write_text(content)
    with pytest.raises(ScanRefusedError):
        run_scan("trial", root=project, client=make_client())
    assert len(server.calls) == 0


# --- official runs


@pytest.mark.parametrize(("clean", "route"), [(False, False), (None, False), (True, True), (True, None)])
def test_official_run_is_refused(
    project: Path, server, monkeypatch: pytest.MonkeyPatch, clean: bool | None, route: bool | None
) -> None:
    monkeypatch.setattr(cli, "git_state", lambda _: ("c", clean))
    monkeypatch.setattr(cli, "has_default_route", lambda: route)
    with pytest.raises(ScanRefusedError, match="official run"):
        run_scan("official", official=True, root=project, client=make_client())
    assert len(server.calls) == 0


def test_official_run_writes_the_head_file(project: Path, server, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "git_state", lambda _: ("c", True))
    monkeypatch.setattr(cli, "has_default_route", lambda: False)
    result = run_scan("official", official=True, root=project, client=make_client())
    assert result.head_file == project / "evidence" / "heads" / f"{result.folder.name}.json"
    content = json.loads(result.head_file.read_bytes())
    assert content == {
        "run": result.folder.name, "status": "completed", "records": verify(result.folder).records, "head": result.head,
    }


def test_trial_run_writes_no_head_file(project: Path, server) -> None:
    assert run_scan("trial", root=project, client=make_client()).head_file is None
    assert not (project / "evidence" / "heads").exists()


# --- environment checks

HEADER = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n"
LOCAL = "eth1 0001A8C0 00000000 0001 0 0 101 00FFFFFF 0 0 0\n"
DEFAULT = "eth1 00000000 0101A8C0 0003 0 0 101 00000000 0 0 0\n"
HALF = "tun0 00000000 0101A8C0 0003 0 0 101 00000080 0 0 0\n"
ZERO = "0" * 32


@pytest.mark.parametrize(
    ("ipv4", "ipv6", "expected"),
    [
        (HEADER + LOCAL, "", False),
        (HEADER + DEFAULT + LOCAL, "", True),
        (HEADER + HALF, "", True),
        (HEADER + LOCAL, f"{ZERO} 00 {ZERO} 00 {ZERO} 0 1 0 3 eth1\n", True),
        (HEADER + LOCAL, f"{ZERO} 00 {ZERO} 00 {ZERO} ffffffff 1 0 200200 lo\n", False),
        (HEADER + "broken\n", "", None),
    ],
)
def test_default_route(tmp_path: Path, ipv4: str, ipv6: str, expected: bool | None) -> None:
    (tmp_path / "v4").write_text(ipv4)
    (tmp_path / "v6").write_text(ipv6)
    assert has_default_route(tmp_path / "v4", tmp_path / "v6") is expected


def test_unreadable_route_table_is_unknown(tmp_path: Path) -> None:
    assert has_default_route(tmp_path / "missing", tmp_path / "missing") is None


def test_git_state_outside_a_repository_is_unknown(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))
    assert git_state(tmp_path) == (None, None)


# --- commands


@pytest.mark.parametrize(
    ("status", "code"), [("completed", 0), ("failed", 1), ("incomplete", 2), ("aborted", 2), ("re-approval required", 3)]
)
def test_scan_command_output_and_exit_code(monkeypatch: pytest.MonkeyPatch, status: str, code: int) -> None:
    result = ScanResult(status, Path("evidence/raw/x"), "f" * 64, 12, 1, ["look here"])
    monkeypatch.setattr(cli, "run_scan", lambda name, official: result)
    done = CliRunner().invoke(cli.app, ["scan", "--name", "trial"])
    assert done.exit_code == code
    assert "f" * 64 in done.output and "WARNING: look here" in done.output


def test_scan_command_refuses_a_bad_name() -> None:
    done = CliRunner().invoke(cli.app, ["scan", "--name", "../x"])
    assert done.exit_code == 1
    assert "nothing was sent" in done.output


@pytest.mark.parametrize("option", ["--target", "--url", "--budget", "--force"])
def test_no_option_changes_target_or_budget(option: str) -> None:
    assert CliRunner().invoke(cli.app, ["scan", "--name", "trial", option, "1"]).exit_code != 0


def test_verify_command(project: Path, server) -> None:
    result = run_scan("trial", root=project, client=make_client())
    arguments = ["verify", str(result.folder), "--expected-head", result.head]
    done = CliRunner().invoke(cli.app, arguments)
    assert (done.exit_code, "valid" in done.output, "WARNING" in done.output) == (0, True, False)
    (result.folder / "collection.json").write_text("{}")
    broken = CliRunner().invoke(cli.app, arguments)
    assert (broken.exit_code, "PROBLEM: collection.json was changed" in broken.output) == (1, True)


def test_parent_folders_come_only_from_approved_files(tmp_path: Path) -> None:
    script = b"[`href`,`ftp/legal.md`],[`href`,`img/a.png`]"
    write_policy(tmp_path, script)
    policy = tmp_path / "policy" / "approved_probes.json"
    content = json.loads(policy.read_text())
    content["requests"] = [{"request": "/ftp/legal.md", "reason": "test"}]
    policy.write_text(json.dumps(content))
    with respx.mock(assert_all_called=False) as router:
        router.get(BASE + "/").respond(200, headers={"Content-Type": "text/html"}, content=INDEX)
        router.get(BASE + "/main.js").respond(200, headers={"Content-Type": "text/javascript"}, content=script)
        router.route(host="127.0.0.1", port=3000).respond(404, text="nothing here")
        folder = run_scan("trial", root=tmp_path, client=make_client()).folder
        sent = [call.request.url.path for call in router.calls]
    paths = [c["path"] for c in json.loads((folder / "extraction.json").read_text())["candidates"]]
    assert "/ftp/" in paths and "/img/" not in paths
    assert "/ftp/" not in sent  # derived, but not approved: never requested
