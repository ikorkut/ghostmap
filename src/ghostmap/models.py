"""Shared data models (R3) that cross module boundaries.

Extraction, observation, check, finding and evidence models.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, computed_field

from ghostmap.shapes import ShapeLabel
from ghostmap.probe_policy import is_denylisted, needs_review

Category = Literal["server_api", "server_page", "client_route", "external_url", "unclassified", "noise"]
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


# --- observation (prober, D17) --------------------------------------------------------------------

Area = Literal["/", "/rest", "/api"]
MatchLevel = Literal["exact", "normalized", "similar", "different"]
AttemptOutcome = Literal[
    "response",
    "access_denied",
    "redirected",
    "rate_limited",
    "timeout",
    "connection_error",
    "invalid_response",
    "too_large",
]
Stability = Literal["stable", "content_varies", "unstable", "single", "none"]

DEFAULT_RESPONSE_NOTE = "indistinguishable from server default response"
MATCHING_LEVELS = frozenset({"exact", "normalized"})


JsonType = Literal["null", "boolean", "number", "string", "array", "object"]


class JsonField(BaseModel):
    """Name, types and "is it empty" of a JSON field. Neither the value nor its length is stored:
    the length alone can give something away, for example the algorithm of a password hash.

    ``shapes`` (D32): only for a filled field whose name looks sensitive, the set of labels from a fixed list
    (for example ``hex_hash_md5_like``), sorted, without counts. None: not recorded.
    """

    model_config = ConfigDict(frozen=True)

    name: str  # path, for example data[].id
    types: list[JsonType]  # every type that occurs, sorted
    empty: bool  # every occurrence is null, "", [] or {}
    shapes: list[ShapeLabel] | None = Field(default=None, exclude_if=lambda value: value is None)  # left out when None


class JsonShape(BaseModel):
    """Fields and record count of a JSON body. Values are never stored."""

    model_config = ConfigDict(frozen=True)

    fields: list[JsonField]
    fields_truncated: bool = False
    record_count: int | None = None


class Fingerprint(BaseModel):
    """What is compared between two responses (D7). It contains no body content except a masked title."""

    model_config = ConfigDict(frozen=True)

    status_code: int
    media_type: str
    size: int
    sha256: str
    normalized_sha256: str
    title: str | None = None
    json_shape: JsonShape | None = None


class BaselineMatch(BaseModel):
    """The default response that is closest to a response, and how close it is."""

    model_config = ConfigDict(frozen=True)

    level: MatchLevel
    reference: str | None  # for example "/rest canary 1" or "index page"; None if nothing is close


class RedirectInfo(BaseModel):
    """A redirect that was received. It is never followed."""

    model_config = ConfigDict(frozen=True)

    location: str
    target_url: str
    in_scope: bool
    reason: str | None = None


class ProbeAttempt(BaseModel):
    """One request and what came back. ``body`` stays in memory for ``checks/`` and is never serialised."""

    model_config = ConfigDict(frozen=True)

    timestamp: datetime
    method: str
    request_target: str
    outcome: AttemptOutcome
    status_code: int | None = None
    headers: list[tuple[str, str]] = []  # masked
    elapsed_ms: int | None = None  # whole numbers only: evidence JSON contains no floats (D19)
    redirect: RedirectInfo | None = None
    fingerprint: Fingerprint | None = None  # only for GET responses
    baseline: BaselineMatch | None = None  # not set for canaries and failed requests
    error: str | None = None
    body: bytes | None = Field(default=None, exclude=True, repr=False)


class Observation(BaseModel):
    """Everything observed for one candidate. It describes facts; judging them is the trust engine's job."""

    model_config = ConfigDict(frozen=True)

    request_target: str
    category: Category
    extraction_confidence: Confidence
    status: Literal["probed", "not_probed"]
    not_probed_reasons: list[str] = []
    attempts: list[ProbeAttempt] = []
    stability: Stability = "none"
    matches_default_response: bool | None = None  # None: nothing to compare, or the attempts disagree
    notes: list[str] = []


class CanaryRecord(BaseModel):
    """One canary request for a path that does not exist."""

    model_config = ConfigDict(frozen=True)

    area: Area
    phase: Literal["opening", "closing"]
    label: str
    attempt: ProbeAttempt


class ProbeRun(BaseModel):
    """Result of one prober run."""

    model_config = ConfigDict(frozen=True)

    status: Literal["completed", "incomplete", "re-approval required"]
    stop_reason: Literal["budget_exhausted", "rate_limited", "target_unavailable"] | None = None
    manifest_differences: list[str] = []
    baseline_check: Literal["stable", "drift", "not_completed", "not_run"] = "not_run"
    warnings: list[str] = []
    canaries: list[CanaryRecord] = []
    source_map: ProbeAttempt | None = None
    observations: list[Observation]
    approved_not_found: list[str] = []
    requests_used: int = 0


# --- checks (D22) -------------------------------------------------------------------------------------

CheckOutcome = Literal["pass", "issue", "not_applicable", "inconclusive"]


class Message(BaseModel):
    """A text as a key and its parameters, independent of a language (D24). ``i18n/`` has the sentences."""

    model_config = ConfigDict(frozen=True)

    key: str
    params: dict[str, int | str | list[str]] = {}


class CheckResult(BaseModel):
    """What a check observed. Severity and final status are decided by the trust engine."""

    model_config = ConfigDict(frozen=True)

    check_id: str
    outcome: CheckOutcome
    summary: str
    context: list[str] = []  # facts that help to judge the result
    # The same in a form that does not depend on wording: the trust engine reads only these (D24).
    message: Message | None = None  # None: evidence from before D24, see ``checks/legacy.py``
    notes: list[Message] = []
    affected: list[str] = []  # request targets
    evidence_ids: list[str] = []


# --- findings (trust engine) ---------------------------------------------------------------------------

ObservationConfidence = Literal["high", "medium", "low", "inconclusive"]
Impact = Literal["high", "medium", "low", "none"]
FindingStatus = Literal["finding", "potential", "false_alarm", "inconclusive", "pass"]


class SourceLocation(BaseModel):
    """Where a path was found in the JavaScript."""

    model_config = ConfigDict(frozen=True)

    file_url: str
    offset: int
    # A derived parent folder (D30): the approved file it comes from. The place above is that file's place.
    derived_from: str | None = Field(default=None, exclude_if=lambda value: value is None)
    # D36: a standard path names its document instead of a place in the JavaScript; robots.txt names its line.
    document: str | None = Field(default=None, exclude_if=lambda value: value is None)
    robots_line: int | None = Field(default=None, exclude_if=lambda value: value is None)


class Rationale(BaseModel):
    """Why a judgement was made, one list for each question. No list may be empty (T-EXP-1)."""

    model_config = ConfigDict(frozen=True)

    confidence: list[Message] = Field(min_length=1)
    impact: list[Message] = Field(min_length=1)
    status: list[Message] = Field(min_length=1)


class PathAssessment(BaseModel):
    """The judgement of one check result on one path. A finding keeps it for each of its paths (T-GRP-9)."""

    model_config = ConfigDict(frozen=True)

    check_id: str
    target_path: str | None  # None: the check saw no suitable response
    source: list[SourceLocation] = []  # empty for "/", canaries and the source map address
    evidence_summary: list[Message] = Field(min_length=1)
    evidence_id: list[str]
    observation_confidence: ObservationConfidence
    impact: Impact
    status: FindingStatus
    rule_ids: list[str] = Field(min_length=1)  # T-EXP-1
    rationale: Rationale


class Contribution(BaseModel):
    """An observation that belongs to the same root cause, with its own evidence."""

    model_config = ConfigDict(frozen=True)

    target_path: str
    message: Message
    evidence_id: list[str] = Field(min_length=1)


class RelatedFinding(BaseModel):
    """Another finding about the same path with a different root cause (T-GRP-13)."""

    model_config = ConfigDict(frozen=True)

    title: Message
    target_path: str | None


class Finding(PathAssessment):
    """One root cause. The inherited fields come from the path that decides (T-GRP-9, T-GRP-12);
    ``evidence_id`` covers all paths. The judgement comes from the rules in ``trust.py``."""

    title: Message
    description: Message | None = None  # only for problems
    timestamp: AwareDatetime
    paths: list[PathAssessment] = Field(min_length=1)
    contributing: list[Contribution] = []
    remediation: list[str]  # T-REM IDs; empty if there is nothing to correct
    related: list[RelatedFinding] = []


# --- evidence (D19) ---------------------------------------------------------------------------------

RecordType = Literal[
    "run_start", "artifact", "manifest_check", "attempt", "observation", "baseline_check", "check", "run_end"
]


class EvidenceRecord(BaseModel):
    """One line of ``evidence.jsonl``. ``hash`` covers every other field, including ``prev_hash``."""

    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)

    index: int
    evidence_id: str
    timestamp: str
    type: RecordType
    payload: dict[str, Any]
    late_redaction: bool
    prev_hash: str
    hash: str


class RunMetadata(BaseModel):
    """Payload of ``run_start``. It contains no user name, host name or absolute path."""

    model_config = ConfigDict(frozen=True)

    run: str
    kind: Literal["trial", "official"]
    target: str
    request_budget: int
    tool_version: str
    python_version: str
    git_commit: str | None
    git_clean: bool | None
    default_route_present: bool | None
    approved_probes_sha256: str
