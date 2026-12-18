"""Manually maintained probe policy: denylist, review rule (D14) and approved requests (D16).

GET should have no side effects, but not every application follows that. Two layers protect the target:

1. ``PROBE_DENYLIST``: paths that are never probed. An approval does not override it.
2. ``ACTION_WORDS``: a GET candidate whose name suggests an action is blocked with ``needs_review``
   until İdil approves exactly that request in ``REVIEW_APPROVALS``.

3. ``policy/approved_probes.json``: the only requests the prober may send, bound to the manifest (URL and
   SHA-256) of all JavaScript files they were approved for. A missing or invalid file is an error, never
   "allow everything".

Both tables live in the code on purpose: every change is visible in the git history with its reason.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import date
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ghostmap.scope import is_in_scope

NOT_APPROVED = "not_approved"
REAPPROVAL_REQUIRED = "re-approval required"

# path -> rationale
PROBE_DENYLIST: dict[str, str] = {
    "/rest/web3/nftMintListen": (
        "The name suggests that it starts an operation with side effects, and it may make the server "
        "connect to an external network, which conflicts with the isolated-environment rule."
    ),
    "/rest/saveLoginIp": "The name says that it writes data.",
    "/rest/repeat-notification": "It triggers an operation, and its information value is low.",
}

# exact request target (path and query as written in the code) -> rationale
REVIEW_APPROVALS: dict[str, str] = {
    "/dataerasure": (
        "GET only opens the form page; the erasure itself is a separate POST, and requests are sent "
        "without a session, so no user can be affected."
    ),
    "/rest/passkey/register-options": "A real browser sends the same request; the effect is negligible.",
    "/api/Challenges/?key=nftMintChallenge": (
        "'mint' only appears in the query filter; the request reads the challenge list."
    ),
}

ACTION_WORDS = (
    "listen",
    "start",
    "stop",
    "reset",
    "delete",
    "remove",
    "apply",
    "submit",
    "mint",
    "erase",
    "logout",
    "checkout",
    "save",
    "repeat",
    "erasure",
    "register",
)


def _normalized(path: str) -> str:
    """Many servers ignore case and a trailing slash, so the denylist does too."""
    return path.rstrip("/").lower()


def is_denylisted(path: str) -> bool:
    return _normalized(path) in {_normalized(entry) for entry in PROBE_DENYLIST}


def needs_review(request_target: str) -> bool:
    """Does the name contain an action word, without an approval for this exact request?

    Words are matched anywhere in the text. This may flag too much (``restart-info``), but the cost
    of that is one manual review; missing a request with side effects costs more.
    """
    if request_target in REVIEW_APPROVALS:
        return False
    name = request_target.lower()
    return any(word in name for word in ACTION_WORDS)


class ApprovedRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    request: str = Field(pattern=r"^/(?:[^/\s{}#][^\s{}#]*)?$")  # a concrete path; no host, no placeholder
    reason: str = Field(min_length=1)


class ApprovedFile(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    url: str
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


class ApprovedProbes(BaseModel):
    """The approved probe list. Approval is for the exact path and query, as written in the code."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    approved_by: str = Field(min_length=1)
    approved_on: date
    files: tuple[ApprovedFile, ...] = Field(min_length=1)  # the manifest, sorted by URL
    requests: tuple[ApprovedRequest, ...] = Field(min_length=1)
    # D36: standard paths, not tied to the JavaScript manifest; only paths of the fixed list in standard_paths.py.
    standard_requests: tuple[ApprovedRequest, ...] = ()

    @model_validator(mode="after")
    def _check_requests(self) -> ApprovedProbes:
        targets = [entry.request for entry in self.requests]
        if len(set(targets)) != len(targets):
            raise ValueError("duplicate request in the approved list")
        for target in targets:
            if is_denylisted(target.split("?", 1)[0]):
                raise ValueError(f"denylisted request in the approved list: {target}")
        return self

    @model_validator(mode="after")
    def _check_standard_requests(self) -> ApprovedProbes:
        from ghostmap.standard_paths import STANDARD_TARGETS  # noqa: PLC0415 - the module imports the models

        targets = [entry.request for entry in self.standard_requests]
        if len(set(targets)) != len(targets):
            raise ValueError("duplicate standard request in the approved list")
        for target in targets:
            if target not in STANDARD_TARGETS:
                raise ValueError(f"not a path of the fixed standard list: {target}")
            if any(entry.request == target for entry in self.requests):
                raise ValueError(f"approved twice, as code request and as standard path: {target}")
        return self

    @model_validator(mode="after")
    def _check_files(self) -> ApprovedProbes:
        urls = [file.url for file in self.files]
        if urls != sorted(set(urls)):
            raise ValueError("the file manifest must be sorted by URL and without duplicates")
        for url in urls:
            if not is_in_scope(url):
                raise ValueError(f"file outside the target scope in the manifest: {url}")
        return self

    def manifest_differences(self, collected: Iterable[tuple[str, str]]) -> list[str]:
        """Compare the collected (URL, SHA-256) pairs with the approved ones. Empty means identical."""
        approved = {file.url: file.sha256 for file in self.files}
        found = dict(collected)
        differences = []
        for url in sorted(approved.keys() | found.keys()):
            if url not in found:
                differences.append(f"removed: {url}")
            elif url not in approved:
                differences.append(f"added: {url}")
            elif found[url] != approved[url]:
                differences.append(f"changed: {url}")
        return differences

    def allows(self, request_target: str) -> bool:
        return any(entry.request == request_target for entry in (*self.requests, *self.standard_requests))


def load_approved_probes(path: Path) -> ApprovedProbes:
    """Read the approved list; raises ``OSError`` or ``ValidationError`` instead of returning a default."""
    return ApprovedProbes.model_validate_json(path.read_bytes())
