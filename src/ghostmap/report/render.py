"""HTML from the report model. One file without JavaScript, links to other sites or anything that has to be loaded.

Everything that did not come from our own text files is escaped (Jinja2 autoescape and :func:`_markup`).
"""

from __future__ import annotations

import base64
import hashlib
import re
from collections import Counter
from collections.abc import Sequence
from typing import Any

from jinja2 import Environment, PackageLoader, StrictUndefined
from markupsafe import Markup, escape

from ghostmap.i18n import Catalogue, Language, load
from ghostmap.models import Message, PathAssessment, SourceLocation
from ghostmap.prober import CANARY_PREFIX, area_of
from ghostmap.report.accuracy_section import AccuracySection
from ghostmap.report.build import Report
from ghostmap.scope import DEFAULT_DELAY_SECONDS
from ghostmap.trust_texts import CODE_EXAMPLES, REMEDIATION_PARTS

_CODE = re.compile(r"`([^`]+)`")
_CANARY = re.compile(r"(ghostmap-canary-)[0-9a-f]{12,}")
LISTED_CATEGORIES = ("server_api", "server_page", "client_route", "unclassified")
COUNTED_CATEGORIES = ("external_url", "noise")


def render_html(
    report: Report, language: Language, languages: Sequence[Language], accuracy: AccuracySection | None = None
) -> str:
    environment = Environment(
        loader=PackageLoader("ghostmap.report", "."),
        autoescape=True,
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    style = _read_style(environment)
    texts = _Texts(load(language))
    return environment.get_template("template.html.j2").render(
        r=report,
        a=accuracy,
        lang=language,
        languages=languages,
        notice=texts.catalogue.notice,
        t=texts.say,
        m=texts.message,
        style=Markup(style),  # our own file, no value is inserted
        style_hash=base64.b64encode(hashlib.sha256(style.encode()).digest()).decode(),
        remedy_parts=REMEDIATION_PARTS,
        remedy_code=CODE_EXAMPLES,
        failed=_failed_checks(report),
        reasons=_reasons(report),
        listed=LISTED_CATEGORIES,
        counted=COUNTED_CATEGORIES,
        delay=str(DEFAULT_DELAY_SECONDS),
        short=_short,
        canary=is_canary,
        unknown_path=_unknown_path,
        real_first=real_first,
        place=_place,
        day=lambda moment: moment.strftime("%Y-%m-%d"),
        minute=lambda moment: moment.strftime("%Y-%m-%d %H:%M UTC"),
    )


def _read_style(environment: Environment) -> str:
    assert environment.loader is not None
    return environment.loader.get_source(environment, "style.css")[0].strip()


class _Texts:
    def __init__(self, catalogue: Catalogue) -> None:
        self.catalogue = catalogue

    def say(self, key: str, **params: int | str | list[str]) -> Markup:
        return self.message(Message(key=key, params=params))

    def message(self, message: Message) -> Markup:
        """Our text with `code` marked, values escaped and marked, numbers plain."""
        found = Markup()
        for kind, text in self.catalogue.parts(message):
            if kind == "text":
                found += _markup(text)
            elif text.isdecimal():
                found += text
            else:
                found += Markup("<code>{}</code>").format(_short(text))
        return found


def _markup(text: str) -> Markup:
    return Markup(_CODE.sub(r"<code>\1</code>", str(escape(text))))


def _short(path: str | None) -> str:
    """The random part of a canary address says nothing. The complete address is in the JSON."""
    return _CANARY.sub(r"\1…", path or "")


def is_canary(path: str | None) -> bool:
    return CANARY_PREFIX in (path or "")


def real_first(paths: Sequence[PathAssessment]) -> list[PathAssessment]:
    """Paths of the application first, canaries after them; otherwise the order stays."""
    return sorted(paths, key=lambda path: is_canary(path.target_path))


def _unknown_path(paths: Sequence[PathAssessment]) -> Message:
    """A problem seen on canaries is seen on any unknown path of their areas: that is what a reader needs to know."""
    areas = list(dict.fromkeys(area_of(p.target_path) for p in paths if p.target_path and is_canary(p.target_path)))
    if len(areas) == 1 and areas != ["/"]:
        return Message(key="ui.unknown_path.single", params={"area": areas[0]})
    if len(areas) == 2 and "/" not in areas:
        return Message(key="ui.unknown_path.pair", params={"first": areas[0], "second": areas[1]})
    return Message(key="ui.unknown_path.many", params={"areas": areas})


def _place(source: SourceLocation) -> str:
    return f"{source.file_url.rsplit('/', 1)[-1]}:{source.offset}"


def _failed_checks(report: Report) -> dict[tuple[str, str], list[PathAssessment]]:
    """Check and message -> every path with a problem. The cache rule is only a contribution, so it is added here."""
    found: dict[tuple[str, str], list[Any]] = {}
    for finding in [*report.findings, *report.potential]:
        for path in finding.paths:
            found.setdefault((path.check_id, path.evidence_summary[0].model_dump_json()), []).append(path)
        for item in finding.contributing:
            if item.message.key == "check.disclosure.cache_unprotected":
                found.setdefault(("disclosure.cache_control", item.message.model_dump_json()), []).append(item)
    return dict(sorted(found.items()))


def _reasons(report: Report) -> list[tuple[str, int]]:
    """Why server addresses were not requested. An address can have several reasons."""
    items = [i for i in report.attack_surface.items if i.category in ("server_api", "server_page")]
    return Counter(reason for item in items for reason in item.not_probed_reasons).most_common()
