"""Report of a finished run: ``report.json`` and one HTML file per language (R5, D24, D26).

Everything comes from the evidence folder. Nothing is sent, and the evidence is not changed.
"""

from __future__ import annotations

import json
import os
from collections.abc import Sequence
from pathlib import Path

from ghostmap.i18n import LANGUAGES, Language
from ghostmap.report.accuracy_section import AccuracySection
from ghostmap.report.build import Report, ReportError, build_report
from ghostmap.report.privacy import check_data, check_text
from ghostmap.report.render import render_html

__all__ = ["Report", "ReportError", "build_report", "write_built", "write_report"]


def write_report(
    evidence_folder: Path,
    reports_root: Path,
    languages: Sequence[Language] = LANGUAGES,
    expected_head: str | None = None,
    report_commit: str | None = None,
    accuracy: AccuracySection | None = None,
) -> list[Path]:
    """Write the report and return its files, JSON first. An older report of the same run is replaced.

    All files are prepared in memory first: an error never leaves half a report. ``accuracy`` comes only from
    ``ghostmap measure`` (D27); it adds ``accuracy.json`` and a section to the HTML.
    """
    report = build_report(evidence_folder, expected_head, report_commit)
    return write_built(report, reports_root, languages, accuracy)


def write_built(
    report: Report,
    reports_root: Path,
    languages: Sequence[Language],
    accuracy: AccuracySection | None = None,
    extra: dict[str, str] | None = None,
) -> list[Path]:
    """``extra``: more files of the measurement (for example ``naive.json``, ``naive.md``), checked like the others."""
    check_data(report.model_dump(mode="json"))
    contents = {"report.json": report.model_dump_json(indent=2) + "\n"}
    if accuracy is not None:
        check_data(accuracy.model_dump(mode="json"))
        contents["accuracy.json"] = accuracy.model_dump_json(indent=2) + "\n"
    for name, text in (extra or {}).items():
        if name.endswith(".json"):
            check_data(json.loads(text))
        contents[name] = text
    for language in languages:
        contents[f"report.{language}.html"] = render_html(report, language, languages, accuracy)
    for text in contents.values():
        check_text(text)

    folder = reports_root / report.run.name
    folder.mkdir(parents=True, exist_ok=True)
    written = []
    for name, text in contents.items():
        temporary = folder / f".{name}.tmp"
        temporary.write_text(text, encoding="utf-8")
        os.replace(temporary, folder / name)
        written.append(folder / name)
    return written
