"""Prober: observe the approved server paths with GET requests (D6–D8, D16, D17).

Order of a run:

1. The manifest of collected JavaScript files must equal the approved one; otherwise nothing is sent.
2. Opening canaries: two random, non-existent paths in each area (``/``, ``/rest``, ``/api``).
3. One request for ``main.js.map``.
4. Pass 1 and pass 2 over the approved requests, high confidence first. A third attempt follows only
   where the two results differ or one failed.
5. Closing canaries: one per area. If they no longer match the opening ones, the server's default
   response changed during the run and the soft-404 comparisons cannot be trusted.

The prober records what it saw. What an observation means is decided in ``trust.py``.
"""

from __future__ import annotations

import secrets
from collections.abc import Callable
from datetime import UTC, datetime
from itertools import combinations
from urllib.parse import urljoin, urlsplit

from ghostmap.collector import CollectionResult
from ghostmap.fingerprint import closest, compare, fingerprint, fingerprint_of
from ghostmap.http import GhostMapClient, HttpResult, RequestFailedError
from ghostmap.models import (
    CONFIDENCE_ORDER,
    DEFAULT_RESPONSE_NOTE,
    MATCHING_LEVELS,
    Area,
    AttemptOutcome,
    CanaryRecord,
    Candidate,
    Fingerprint,
    Observation,
    ProbeAttempt,
    ProbeRun,
    RedirectInfo,
    Stability,
)
from ghostmap.probe_policy import NOT_APPROVED, REAPPROVAL_REQUIRED, ApprovedProbes, is_denylisted
from ghostmap.redaction import mask_headers, mask_text

AREAS: tuple[Area, ...] = ("/", "/rest", "/api")
OPENING_CANARIES_PER_AREA = 2
CLOSING_RESERVE = len(AREAS)  # budget kept back for the closing canaries
MAX_CONSECUTIVE_FAILURES = 3
CANARY_PREFIX = "ghostmap-canary-"

DRIFT_WARNING = "baseline drift detected – results may be unreliable"
BASELINE_NOT_VERIFIED_WARNING = "baseline could not be re-checked at the end of the run"


# Called directly after every request: (role, label, attempt). The evidence chain uses it.
AttemptListener = Callable[[str, str | None, ProbeAttempt], None]


class ProbeNotApprovedError(Exception):
    """A request that is not approved reached the sending step. This is a bug in GhostMap."""


def probe(
    client: GhostMapClient,
    collection: CollectionResult,
    candidates: list[Candidate],
    approved: ApprovedProbes,
    now: Callable[[], datetime] = lambda: datetime.now(UTC),
    new_code: Callable[[], str] = lambda: secrets.token_hex(8),
    on_attempt: AttemptListener = lambda role, label, attempt: None,
) -> ProbeRun:
    """Probe the approved candidates. ``now`` and ``new_code`` can be replaced in tests."""
    approved_not_found = _approved_not_found(candidates, approved)
    differences = approved.manifest_differences((file.url, file.sha256) for file in collection.files)
    if differences:
        return ProbeRun(
            status="re-approval required",
            manifest_differences=differences,
            observations=[_not_probed(c, c.probe_block_reasons or [REAPPROVAL_REQUIRED]) for c in candidates],
            approved_not_found=approved_not_found,
        )

    run = _Run(client, collection, approved, now, new_code, on_attempt)
    used_before = client.guard.budget.used
    run.opening_canaries()
    run.source_map_request()
    run.probe_all(_targets(candidates, approved))
    run.closing_canaries()

    observations = [run.observation(candidate) for candidate in candidates]
    skipped = [o for c, o in zip(candidates, observations) if o.status == "not_probed" and _may_probe(c, approved)]
    return ProbeRun(
        status="incomplete" if run.stop_reason or skipped else "completed",
        stop_reason=run.stop_reason,
        baseline_check=run.baseline_check,
        warnings=run.warnings,
        canaries=run.canaries,
        source_map=run.source_map,
        observations=observations,
        approved_not_found=approved_not_found,
        requests_used=client.guard.budget.used - used_before,
    )


def area_of(request_target: str) -> Area:
    path = request_target.split("?", 1)[0]
    for area in ("/rest", "/api"):
        if path == area or path.startswith(area + "/"):
            return area
    return "/"


def _may_probe(candidate: Candidate, approved: ApprovedProbes) -> bool:
    return candidate.probe_eligible and approved.allows(candidate.request_target)


def _targets(candidates: list[Candidate], approved: ApprovedProbes) -> list[str]:
    """Approved requests without duplicates, highest extraction confidence first, then by name."""
    allowed = [c for c in candidates if _may_probe(c, approved)]
    allowed.sort(key=lambda c: (-CONFIDENCE_ORDER[c.extraction_confidence], c.request_target))
    return list(dict.fromkeys(c.request_target for c in allowed))


def _approved_not_found(candidates: list[Candidate], approved: ApprovedProbes) -> list[str]:
    found = {candidate.request_target for candidate in candidates}
    return [entry.request for entry in approved.requests if entry.request not in found]


def _not_probed(candidate: Candidate, reasons: list[str]) -> Observation:
    return Observation(
        request_target=candidate.request_target,
        category=candidate.category,
        extraction_confidence=candidate.extraction_confidence,
        status="not_probed",
        not_probed_reasons=reasons,
    )


class _Run:
    """State of one run."""

    def __init__(
        self,
        client: GhostMapClient,
        collection: CollectionResult,
        approved: ApprovedProbes,
        now: Callable[[], datetime],
        new_code: Callable[[], str],
        on_attempt: AttemptListener = lambda role, label, attempt: None,
    ) -> None:
        self.client = client
        self.collection = collection
        self.approved = approved
        self.now = now
        self.new_code = new_code
        self.on_attempt = on_attempt
        self.stop_reason: str | None = None
        self.failures_in_a_row = 0
        self.canaries: list[CanaryRecord] = []
        self.source_map: ProbeAttempt | None = None
        self.attempts: dict[str, list[ProbeAttempt]] = {}
        self.baseline_check = "not_run"
        self.warnings: list[str] = []

    # sending

    def may_send(self, reserve: int = CLOSING_RESERVE) -> bool:
        if self.stop_reason is not None:
            return False
        if self.client.guard.budget.remaining <= reserve:
            self.stop_reason = "budget_exhausted"
            return False
        return True

    def send(self, method: str, request_target: str) -> ProbeAttempt:
        """Send one request and describe the outcome. Two outcomes can stop the whole run."""
        timestamp = self.now()
        url = urljoin(self.collection.base_url, request_target)
        try:
            result = self.client.request(method, url)
        except RequestFailedError as error:
            if error.kind in ("timeout", "connection_error"):
                self.failures_in_a_row += 1
                if self.failures_in_a_row >= MAX_CONSECUTIVE_FAILURES:
                    self.stop_reason = "target_unavailable"
            else:
                self.failures_in_a_row = 0  # the target did answer
            return ProbeAttempt(
                timestamp=timestamp,
                method=method,
                request_target=request_target,
                outcome=error.kind,
                error=mask_text(str(error)),
            )
        self.failures_in_a_row = 0
        if result.status_code == 429:
            self.stop_reason = "rate_limited"
        return _attempt_of(result, timestamp, method, request_target)

    def send_probe(self, method: str, request_target: str) -> ProbeAttempt:
        """The last check before an approved request is sent (defense in depth, D16)."""
        if not self.approved.allows(request_target) or is_denylisted(request_target.split("?", 1)[0]):
            raise ProbeNotApprovedError(request_target)
        attempt = self.send(method, request_target)
        return self.with_baseline(attempt)

    # canaries

    def send_canary(self, area: Area) -> ProbeAttempt:
        return self.send("GET", f"{area.rstrip('/')}/{CANARY_PREFIX}{self.new_code()}")

    def add_canary(self, canary: CanaryRecord) -> None:
        self.canaries.append(canary)
        self.on_attempt(f"{canary.phase}_canary", canary.label, canary.attempt)

    def opening_canaries(self) -> None:
        for area in AREAS:
            for number in range(1, OPENING_CANARIES_PER_AREA + 1):
                if not self.may_send():
                    return
                attempt = self.send_canary(area)
                self.add_canary(CanaryRecord(area=area, phase="opening", label=f"{area} canary {number}", attempt=attempt))

    def closing_canaries(self) -> None:
        """Check GhostMap's own measuring conditions: is the default response still the same?"""
        if not self.canaries:
            return
        levels = []
        for area in AREAS:
            if self.stop_reason in ("rate_limited", "target_unavailable") or self.client.guard.budget.remaining < 1:
                break
            attempt = self.send_canary(area)
            match = closest(attempt.fingerprint, self.opening_fingerprints(area)) if attempt.fingerprint else None
            attempt = attempt.model_copy(update={"baseline": match})
            self.add_canary(CanaryRecord(area=area, phase="closing", label=f"{area} closing canary", attempt=attempt))
            levels.append(match.level if match else None)

        if any(level is not None and level not in MATCHING_LEVELS for level in levels):
            self.baseline_check = "drift"
            self.warnings.append(DRIFT_WARNING)
        elif len(levels) < len(AREAS) or None in levels:
            self.baseline_check = "not_completed"
            self.warnings.append(BASELINE_NOT_VERIFIED_WARNING)
        else:
            self.baseline_check = "stable"

    def opening_fingerprints(self, area: Area) -> list[tuple[str, Fingerprint]]:
        return [
            (canary.label, canary.attempt.fingerprint)
            for canary in self.canaries
            if canary.area == area and canary.phase == "opening" and canary.attempt.fingerprint
        ]

    def with_baseline(self, attempt: ProbeAttempt) -> ProbeAttempt:
        """Compare with every opening canary (own area first) and with the index page."""
        if attempt.fingerprint is None:
            return attempt
        own_area = area_of(attempt.request_target)
        references = self.opening_fingerprints(own_area)
        for area in AREAS:
            if area != own_area:
                references += self.opening_fingerprints(area)
        index = self.collection
        references.append(("index page", fingerprint(index.index_status, index.index_content_type, index.index_html, "/")))
        return attempt.model_copy(update={"baseline": closest(attempt.fingerprint, references)})

    # source map and approved requests

    def source_map_request(self) -> None:
        """One request for ``main.js.map`` (D6), only if ``main.js`` itself was collected."""
        main = next((urlsplit(f.url).path for f in self.collection.files if urlsplit(f.url).path.endswith("/main.js")), None)
        if main is not None and self.may_send():
            self.source_map = self.with_baseline(self.send("GET", main + ".map"))
            self.on_attempt("source_map", None, self.source_map)

    def probe_all(self, targets: list[str]) -> None:
        # Without a default response to compare with, a result could not be interpreted (D7).
        targets = [target for target in targets if self.opening_fingerprints(area_of(target))]
        for needed in (lambda _: True, lambda _: True, _needs_third_attempt):
            for target in targets:
                attempts = self.attempts.setdefault(target, [])
                if not needed(attempts):
                    continue
                if not self.may_send():
                    return
                attempt = self.send_probe(_next_method(attempts), target)
                attempts.append(attempt)
                self.on_attempt("probe", None, attempt)

    # result

    def observation(self, candidate: Candidate) -> Observation:
        if not candidate.probe_eligible:
            return _not_probed(candidate, candidate.probe_block_reasons)
        if not self.approved.allows(candidate.request_target):
            return _not_probed(candidate, [NOT_APPROVED])
        attempts = self.attempts.get(candidate.request_target, [])
        if not attempts:
            return _not_probed(candidate, [self.stop_reason or "no_baseline"])

        matches = {a.baseline.level in MATCHING_LEVELS for a in attempts if a.baseline}
        matches_default = matches.pop() if len(matches) == 1 else None
        return Observation(
            request_target=candidate.request_target,
            category=candidate.category,
            extraction_confidence=candidate.extraction_confidence,
            status="probed",
            attempts=attempts,
            stability=stability_of(attempts),
            matches_default_response=matches_default,
            notes=candidate.probe_notes + ([DEFAULT_RESPONSE_NOTE] if matches_default else []),
        )


# --- attempts -------------------------------------------------------------------------------------


def _attempt_of(result: HttpResult, timestamp: datetime, method: str, request_target: str) -> ProbeAttempt:
    redirect = None
    if result.redirect is not None:
        redirect = RedirectInfo(
            location=mask_text(result.redirect.location),
            target_url=mask_text(result.redirect.target_url),
            in_scope=result.redirect.in_scope,
            reason=mask_text(result.redirect.reason) if result.redirect.reason else None,
        )
    return ProbeAttempt(
        timestamp=timestamp,
        method=method,
        request_target=request_target,
        outcome=_outcome(result),
        status_code=result.status_code,
        headers=mask_headers(result.headers),
        elapsed_ms=round(result.elapsed_seconds * 1000),
        redirect=redirect,
        fingerprint=fingerprint_of(result, request_target) if method == "GET" else None,
        body=result.body if method == "GET" else None,
    )


def _outcome(result: HttpResult) -> AttemptOutcome:
    if result.status_code == 429:
        return "rate_limited"
    if result.status_code in (401, 403):
        return "access_denied"
    if result.redirect is not None:
        return "redirected"
    return "response"


def _next_method(attempts: list[ProbeAttempt]) -> str:
    """GET, except after a body over the size limit: HEAD still shows the status and headers."""
    return "HEAD" if any(attempt.outcome == "too_large" for attempt in attempts) else "GET"


def _needs_third_attempt(attempts: list[ProbeAttempt]) -> bool:
    if any(attempt.method == "HEAD" for attempt in attempts):
        return False
    prints = [attempt.fingerprint for attempt in attempts]
    if any(item is None for item in prints):
        return True
    return any(compare(one, other) not in MATCHING_LEVELS for one, other in combinations(prints, 2))


def stability_of(attempts: list[ProbeAttempt]) -> Stability:
    """Compare the GET responses of one request with each other. Failed attempts are not responses."""
    prints = [attempt.fingerprint for attempt in attempts if attempt.fingerprint]
    if len(prints) < 2:
        return "single" if prints else "none"
    if len({(item.status_code, item.media_type) for item in prints}) > 1:
        return "unstable"
    if all(compare(one, other) in MATCHING_LEVELS for one, other in combinations(prints, 2)):
        return "stable"
    return "content_varies"
