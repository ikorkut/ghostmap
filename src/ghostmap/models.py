"""Shared data models (R3) that cross module boundaries.

Only the extraction models exist so far; Observation, Finding, EvidenceRecord and RunMetadata
will be added with the modules that produce them.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, computed_field

from ghostmap.probe_policy import is_denylisted, needs_review

Category = Literal["server_api", "server_page", "client_route", "external_url", "noise"]
Confidence = Literal["high", "medium", "low"]
QueryKind = Literal["constant", "dynamic", "masked"]

PROBEABLE_CATEGORIES = frozenset({"server_api", "server_page"})
POLICY_METHODS = frozenset({"GET", "HEAD"})
RUNTIME_PARAMS_NOTE = "probe differs from the code's request: runtime params omitted"
CONFIDENCE_ORDER: dict[str, int] = {"low": 0, "medium": 1, "high": 2}


class QueryParam(BaseModel):
    """One query parameter. ``value`` is only kept for constant, non-secret values (D4, D10)."""

    model_config = ConfigDict(frozen=True)

    name: str
    kind: QueryKind
    value: str | None = None


class SourceRef(BaseModel):
    """One place in the code where a candidate was found."""

    model_config = ConfigDict(frozen=True)

    file_url: str
    offset: int
    line: int
    column: int
    pattern: str
    http_method: str | None = None
    has_runtime_params: bool = False  # the call passes ``{params: …}``, which is not part of the URL (D15)
    snippet: str


class Candidate(BaseModel):
    """A route or endpoint found in the JavaScript (D2, D4, D5).

    ``probe_eligible`` and ``probe_block_reasons`` follow only from the fixed rules in
    ``docs/decisions.md``; they are not trust-engine decisions.
    """

    model_config = ConfigDict(frozen=True)

    path: str
    query: list[QueryParam] = []
    category: Category
    parametric: bool
    extraction_confidence: Confidence
    http_methods: list[str] = []
    unresolved: bool = False
    unresolved_reasons: list[str] = []
    service_base: bool = False  # base address of a service class, e.g. host=X.hostServer+`/api/Products` (D13)
    noise_rule: str | None = None
    policy_blocks: list[str] = []
    sources: list[SourceRef]

    @computed_field  # type: ignore[prop-decorator]
    @property
    def probe_block_reasons(self) -> list[str]:
        reasons: list[str] = []
        if self.category not in PROBEABLE_CATEGORIES:
            reasons.append("category_not_probeable")
        if self.parametric:
            reasons.append("parametric")
        if self.unresolved:
            reasons.append("unresolved")
        if self.service_base and not self.http_methods:
            reasons.append("service_base_not_called")
        if self.http_methods and not POLICY_METHODS.intersection(self.http_methods):
            reasons.append("method_outside_policy")
        if any(param.kind == "masked" for param in self.query):
            reasons.append("masked_query_value")
        reasons.extend(self.policy_blocks)
        if is_denylisted(self.path):
            reasons.append("denylisted")
        would_be_requested = not self.http_methods or POLICY_METHODS.intersection(self.http_methods)
        if self.category in PROBEABLE_CATEGORIES and would_be_requested and needs_review(self.request_target):
            reasons.append("needs_review")
        return reasons

    @computed_field  # type: ignore[prop-decorator]
    @property
    def probe_eligible(self) -> bool:
        return not self.probe_block_reasons

    @computed_field  # type: ignore[prop-decorator]
    @property
    def has_runtime_params(self) -> bool:
        return any(source.has_runtime_params for source in self.sources)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def probe_notes(self) -> list[str]:
        """Notes the report shows next to the probe result (D15)."""
        reads = [source for source in self.sources if source.http_method in POLICY_METHODS]
        # If the code also sends the request without params, the probe matches that call.
        if self.probe_eligible and reads and all(source.has_runtime_params for source in reads):
            return [RUNTIME_PARAMS_NOTE]
        return []

    @computed_field  # type: ignore[prop-decorator]
    @property
    def request_target(self) -> str:
        """Path plus query exactly as written in the code (D4); placeholders stay visible."""
        if not self.query:
            return self.path
        rendered = []
        for param in self.query:
            if param.kind == "constant":
                rendered.append(f"{param.name}={param.value}")
            elif param.kind == "masked":
                rendered.append(f"{param.name}=<redacted>")
            else:
                rendered.append(f"{param.name}={{dynamic}}")
        return self.path + "?" + "&".join(rendered)


class UnextractableRoute(BaseModel):
    """A route that exists in the code but whose path cannot be extracted (D12, ``matcher:``)."""

    model_config = ConfigDict(frozen=True)

    file_url: str
    offset: int
    line: int
    column: int
    pattern: str
    snippet: str
    note: str = "detected but path not extractable"


class ExtractionStats(BaseModel):
    model_config = ConfigDict(frozen=True)

    files_scanned: int
    expressions_read: int
    expressions_unreadable: int


class ExtractionResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    candidates: list[Candidate]
    unextractable: list[UnextractableRoute]
    stats: ExtractionStats
