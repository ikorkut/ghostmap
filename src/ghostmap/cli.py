"""Command line: ``ghostmap scan``, ``verify``, ``report`` and ``measure`` (D19, D26, D27).

There is deliberately no option that changes the target, the request budget or the approval.

Exit codes of ``scan``: 0 completed, 1 error, 2 incomplete or aborted, 3 re-approval required.
Exit codes of ``verify``: 0 valid, 1 invalid, 2 incomplete.
Exit codes of ``report``: 0 written, 1 error. A report that fails after a scan does not change the exit code of ``scan``.
"""

from __future__ import annotations

import hashlib
import json
import platform
import re
import subprocess
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import urljoin

import typer

from ghostmap.checks import run_checks
from ghostmap.checks.base import Response, attempt_response
from ghostmap.collector import DEFAULT_BASE_URL, CollectorError, collect
from ghostmap.evidence import EvidenceWriter, canonical_json, late_redaction_warning
from ghostmap.evidence import verify as verify_folder
from ghostmap.extractor import extract, with_parent_folders
from ghostmap.http import GhostMapClient
from ghostmap.i18n import LANGUAGES, Language
from ghostmap.models import ProbeAttempt, ProbeRun, RunMetadata
from ghostmap.probe_policy import ApprovedProbes, load_approved_probes
from ghostmap.prober import probe
from ghostmap.report import build_report, write_built, write_report
from ghostmap.scope import ScopeGuard
from ghostmap.standard_paths import ROBOTS_PATH, is_robots, robots_paths, with_standard_paths

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SCAN_EXIT_CODES = {"completed": 0, "failed": 1, "incomplete": 2, "aborted": 2, "re-approval required": 3}
VERIFY_EXIT_CODES = {"valid": 0, "invalid": 1, "incomplete": 2}
_RUN_NAME = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
MAX_RUN_NAME_LENGTH = 40

# Error pages of typer can print local variables; these could contain response data.
app = typer.Typer(add_completion=False, pretty_exceptions_enable=False, help=__doc__)


class ScanRefusedError(Exception):
    """The scan may not start. Nothing was sent."""


@dataclass(frozen=True)
class ScanResult:
    status: str
    folder: Path
    head: str
    requests_used: int
    late_redactions: int
    warnings: list[str]
    head_file: Path | None = None
    error: str | None = None


# --- environment checks (local files only, nothing is sent) -------------------------------------------


def has_default_route(ipv4: Path = Path("/proc/net/route"), ipv6: Path = Path("/proc/net/ipv6_route")) -> bool | None:
    """Is there a route to the internet? ``None`` if the routing tables cannot be read.

    Routes for half of the address space (``0.0.0.0/1``, used by some VPNs) count too.
    """
    try:
        for line in ipv4.read_text(encoding="ascii").splitlines()[1:]:
            columns = line.split()
            if columns[7] in ("00000000", "00000080"):
                return True
        if ipv6.exists():
            for line in ipv6.read_text(encoding="ascii").splitlines():
                columns = line.split()
                if int(columns[1], 16) <= 1 and columns[9] != "lo":
                    return True
    except (OSError, ValueError, IndexError):
        return None
    return False


def git_state(root: Path) -> tuple[str | None, bool | None]:
    """Commit hash and "no uncommitted changes"; ``None`` where git gives no answer."""
    commit = _git(root, "rev-parse", "HEAD")
    changes = _git(root, "status", "--porcelain")
    return commit, None if changes is None else changes == ""


def _git(root: Path, *arguments: str) -> str | None:
    try:
        done = subprocess.run(["git", *arguments], cwd=root, capture_output=True, text=True, timeout=10, check=True)
    except (OSError, subprocess.SubprocessError):
        return None
    return done.stdout.strip()


def _tool_version() -> str:
    try:
        return version("ghostmap")
    except PackageNotFoundError:
        return "unknown"


# --- scan ------------------------------------------------------------------------------------------------


def run_scan(name: str, official: bool = False, root: Path = PROJECT_ROOT, client: GhostMapClient | None = None) -> ScanResult:
    """Run collector, extractor and prober with one request budget and write the evidence folder.

    Raises :class:`ScanRefusedError` before the first request if the run may not start.
    """
    if len(name) > MAX_RUN_NAME_LENGTH or not _RUN_NAME.fullmatch(name):
        raise ScanRefusedError("the name may contain only lower-case letters, digits and single hyphens")
    run_name = f"{datetime.now(UTC):%Y-%m-%d}-{name}"
    folder = root / "evidence" / "raw" / run_name
    head_file = root / "evidence" / "heads" / f"{run_name}.json" if official else None
    if folder.exists() or (head_file is not None and head_file.exists()):
        raise ScanRefusedError(f"evidence for {run_name} already exists and is never overwritten")

    policy_file = root / "policy" / "approved_probes.json"
    try:
        approved = load_approved_probes(policy_file)
        policy_bytes = policy_file.read_bytes()
    except (OSError, ValueError) as error:
        raise ScanRefusedError(f"the approved probe list cannot be used: {type(error).__name__}") from error

    commit, clean = git_state(root)
    default_route = has_default_route()
    if official:
        _check_official(clean, default_route)

    client = client if client is not None else GhostMapClient(guard=ScopeGuard())
    metadata = RunMetadata(
        run=run_name,
        kind="official" if official else "trial",
        target=DEFAULT_BASE_URL,
        request_budget=client.guard.budget.limit,
        tool_version=_tool_version(),
        python_version=platform.python_version(),
        git_commit=commit,
        git_clean=clean,
        default_route_present=default_route,
        approved_probes_sha256=hashlib.sha256(policy_bytes).hexdigest(),
    )
    with client, EvidenceWriter(folder) as evidence:
        evidence.append("run_start", metadata.model_dump(mode="json"))
        warnings: list[str] = []
        details: dict[str, Any] = {}
        error_text = None
        try:
            evidence.add_artifact("approved_probes.json", json.loads(policy_bytes))
            result = _pipeline(client, approved, evidence)
            status, warnings = result.status, list(result.warnings)
            details["stop_reason"] = result.stop_reason
        except KeyboardInterrupt:
            status = "aborted"
        except CollectorError as error:
            status, error_text = "failed", str(error)
        except Exception as error:  # the chain must be closed whatever happened
            # Only the type: the message could contain response data or a local path.
            status, error_text = "failed", type(error).__name__
        used = client.guard.budget.used
        evidence.seal(status, requests_used=used, error=error_text, **details)

        if evidence.late_redactions:
            warnings.append(late_redaction_warning(evidence.late_redactions))
        if head_file is not None:
            _write_head_file(head_file, run_name, status, evidence)
        return ScanResult(status, folder, evidence.head, used, evidence.late_redactions, warnings, head_file, error_text)


def _check_official(git_clean: bool | None, default_route: bool | None) -> None:
    """Conditions of the rules of engagement. An unknown state counts as not fulfilled."""
    if git_clean is not True:
        raise ScanRefusedError("official run: the git working tree is not clean or cannot be checked")
    if default_route is not False:
        raise ScanRefusedError("official run: there is a route to the internet, or it cannot be checked")


def _pipeline(client: GhostMapClient, approved: ApprovedProbes, evidence: EvidenceWriter) -> ProbeRun:
    collection = collect(client, DEFAULT_BASE_URL)
    collection_id = evidence.add_artifact("collection.json", collection.model_dump(mode="json")).evidence_id
    extraction = with_parent_folders(extract(collection), approved.allows)  # D30: only from approved files
    # D36, after the parent folders: a folder is never derived from a standard path.
    extraction = with_standard_paths(extraction, collection.base_url)
    evidence.add_artifact("extraction.json", extraction.model_dump(mode="json"))
    differences = approved.manifest_differences((file.url, file.sha256) for file in collection.files)
    evidence.append("manifest_check", {"matches": not differences, "differences": differences})

    attempt_ids: dict[str, list[str]] = {}
    responses = [
        Response("/", collection_id, collection.index_status, collection.index_headers, body=collection.index_html)
    ]

    failed: set[str] = set()  # request targets with a failed attempt
    robots: dict[str, bytes] = {}  # evidence ID -> body of an answered robots.txt (D36)

    def record_attempt(role: str, label: str | None, attempt: ProbeAttempt) -> None:
        record = evidence.append("attempt", {"role": role, "label": label, **attempt.model_dump(mode="json")})
        if role == "probe":
            attempt_ids.setdefault(attempt.request_target, []).append(record.evidence_id)
        response = attempt_response(record.evidence_id, record.payload, attempt.body)
        if response is not None:
            responses.append(response)
        elif role == "probe":
            failed.add(attempt.request_target)
        if role == "probe" and response is not None and response.status_code == 200 and attempt.body is not None:
            if is_robots(attempt.request_target, next(iter(response.values("content-type")), None)):
                robots[record.evidence_id] = attempt.body

    result = probe(client, collection, extraction.candidates, approved, on_attempt=record_attempt)
    for observation in result.observations:
        payload = observation.model_dump(mode="json", exclude={"attempts"})
        ids = attempt_ids.get(observation.request_target, []) if observation.attempts else []
        evidence.append("observation", {**payload, "attempt_ids": ids})
    evidence.append(
        "baseline_check",
        {"result": result.baseline_check, "warnings": result.warnings, "approved_not_found": result.approved_not_found},
    )
    for check_result in run_checks(responses, failed):
        evidence.append("check", check_result.model_dump(mode="json"))
    if robots:  # inventory only, never requested (D36); the first answer counts
        evidence_id, body = next(iter(robots.items()))
        named = robots_paths(body, urljoin(collection.base_url, ROBOTS_PATH))
        evidence.add_artifact("robots.json", {"evidence_id": evidence_id, "candidates": [c.model_dump(mode="json") for c in named]})
    return result


def _write_head_file(path: Path, run_name: str, status: str, evidence: EvidenceWriter) -> None:
    """Small file for git. Together with the copy outside the repository it anchors the chain."""
    path.parent.mkdir(parents=True, exist_ok=True)
    content = {"run": run_name, "status": status, "records": evidence.count, "head": evidence.head}
    with path.open("xb") as file:
        file.write(canonical_json(content) + b"\n")


# --- commands ----------------------------------------------------------------------------------------------


@app.command()
def scan(
    name: Annotated[str, typer.Option(help="Short name of the run, for example: trial")],
    official: Annotated[bool, typer.Option("--official", help="Requires a clean git tree and no internet route.")] = False,
) -> None:
    """Collect, extract and probe the approved requests of the local Juice Shop."""
    try:
        result = run_scan(name, official)
    except ScanRefusedError as error:
        typer.echo(f"Not started, nothing was sent: {error}", err=True)
        raise typer.Exit(1) from error

    typer.echo(f"Status:    {result.status}" + (f" ({result.error})" if result.error else ""))
    typer.echo(f"Requests:  {result.requests_used}")
    typer.echo(f"Evidence:  {result.folder}")
    typer.echo(f"Head hash: {result.head}")
    for warning in result.warnings:
        typer.echo(f"WARNING: {warning}")
    if result.head_file is not None:
        typer.echo(f"Commit this file: {result.head_file}")
    typer.echo("Keep the head hash outside the evidence folder; 'ghostmap verify' needs it.")
    try:
        for path in make_report(result.folder, LANGUAGES):
            typer.echo(f"Report:    {path}")
    except Exception as error:  # the evidence is complete; the report can be made again later
        typer.echo(f"WARNING: no report was written ({type(error).__name__}). Try: ghostmap report {result.folder}")
    raise typer.Exit(SCAN_EXIT_CODES[result.status])


def make_report(
    folder: Path, languages: tuple[Language, ...], expected_head: str | None = None, root: Path = PROJECT_ROOT
) -> list[Path]:
    """Write the report below ``reports/``. For an official run, the head hash stored in the repository is used."""
    return write_report(folder, root / "reports", languages, stored_head(folder, expected_head, root), git_state(root)[0])


def stored_head(folder: Path, expected_head: str | None, root: Path = PROJECT_ROOT) -> str | None:
    head_file = root / "evidence" / "heads" / f"{folder.resolve().name}.json"
    if expected_head is None and head_file.exists():
        return str(json.loads(head_file.read_bytes())["head"])
    return expected_head


@app.command()
def report(
    folder: Annotated[Path, typer.Argument(help="Run folder, for example evidence/raw/2026-01-01-trial")],
    expected_head: Annotated[str | None, typer.Option(help="Head hash that was kept outside the folder.")] = None,
    lang: Annotated[Literal["en", "tr", "both"], typer.Option(help="Language of the HTML report.")] = "both",
) -> None:
    """Write report.json and the HTML report of a finished run. Sends nothing and does not change the evidence."""
    try:
        written = make_report(folder, LANGUAGES if lang == "both" else (lang,), expected_head)
    except (OSError, ValueError, KeyError) as error:
        typer.echo(f"No report: {error}", err=True)
        raise typer.Exit(1) from error
    for path in written:
        typer.echo(f"Written: {path}")


@app.command()
def measure(
    folder: Annotated[Path, typer.Argument(help="Run folder, for example evidence/raw/2026-01-01-trial")],
    label: Annotated[Literal["development", "official"], typer.Option(help="official only for an official run.")],
    expected_head: Annotated[str | None, typer.Option(help="Head hash that was kept outside the folder.")] = None,
    lang: Annotated[Literal["en", "tr", "both"], typer.Option(help="Language of the HTML report.")] = "both",
    naive: Annotated[bool, typer.Option(help="Also simulate two naive scanners on the same responses (D28).")] = False,
) -> None:
    """Compare a finished run with the frozen reference list and write the report with an accuracy section (D27).

    Sends nothing. This is the only command that reads the reference list.
    """
    from ghostmap.accuracy.measure import MeasureError, load_verdicts
    from ghostmap.accuracy.measure import measure as compare
    from ghostmap.accuracy.naive import load_review, markdown, simulate
    from ghostmap.accuracy.reference import load as load_reference

    root = PROJECT_ROOT
    try:
        report = build_report(folder, stored_head(folder, expected_head, root), git_state(root)[0])
        verdicts = load_verdicts(root / "docs" / "accuracy" / f"verdicts-{report.run.name}.json")
        section = compare(report, folder, load_reference(), label, verdicts)
        extra = {}
        if naive:
            review = load_review(root / "docs" / "accuracy" / f"naive-review-{report.run.name}.json")
            simulated = simulate(report, folder, review)
            section = section.model_copy(update={"naive": simulated.summaries})
            extra = {
                "naive.json": simulated.model_dump_json(indent=2) + "\n",
                "naive.md": markdown(simulated, section),
            }
        written = write_built(report, root / "reports", LANGUAGES if lang == "both" else (lang,), section, extra)
    except (OSError, ValueError, KeyError, MeasureError) as error:
        typer.echo(f"No measurement: {error}", err=True)
        raise typer.Exit(1) from error
    typer.echo(f"Measured {report.run.name} ({label}): " + ", ".join(f"{k} {v}" for k, v in section.counts.items()))
    typer.echo(f"Findings without a challenge: {len(section.not_on_list)}, verdict pending: "
               f"{sum(n.verdict == 'pending' for n in section.not_on_list)}")
    for summary in section.naive:
        counts = ", ".join(f"{name} {count}" for name, count in summary.by_class.items())
        typer.echo(f"Simulated {summary.variant}: {summary.total} findings, {counts}")
    for path in written:
        typer.echo(f"Written: {path}")


@app.command()
def verify(
    folder: Annotated[Path, typer.Argument(help="Run folder, for example evidence/raw/2026-01-01-trial")],
    expected_head: Annotated[str | None, typer.Option(help="Head hash that was kept outside the folder.")] = None,
) -> None:
    """Check the hash chain and the files of a run. Sends nothing and changes nothing."""
    result = verify_folder(folder, expected_head)
    typer.echo(f"Result:    {result.status}")
    typer.echo(f"Records:   {result.records}")
    typer.echo(f"Head hash: {result.head}")
    for problem in result.problems:
        typer.echo(f"PROBLEM: {problem}")
    for warning in result.warnings:
        typer.echo(f"WARNING: {warning}")
    raise typer.Exit(VERIFY_EXIT_CODES[result.status])


if __name__ == "__main__":
    app()
