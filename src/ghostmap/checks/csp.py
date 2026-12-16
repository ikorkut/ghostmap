"""Content-Security-Policy: presence and weak points (D22)."""

from __future__ import annotations

import re
from collections.abc import Iterator

from ghostmap.checks.base import Fact, Response, meta_contents, relevant
from ghostmap.redaction import MASK

CHECK_IDS = ("csp.present", "csp.script_src", "csp.object_src", "csp.base_uri")
NOTHING_TO_CHECK = "no HTML page was received"

Policy = dict[str, list[str]]

_NONCE_OR_HASH = re.compile(r"'(?:nonce|sha256|sha384|sha512)-.+'", re.IGNORECASE)
_BROAD_SOURCES = frozenset({"*", "http:", "https:", "data:", "http://*", "https://*"})


def parse_policies(header_values: list[str]) -> list[Policy]:
    """Parse policies. A comma separates policies; of a repeated directive only the first one counts."""
    policies = []
    for text in ",".join(header_values).split(","):
        policy: Policy = {}
        for part in text.split(";"):
            tokens = part.split()
            if tokens:
                policy.setdefault(tokens[0].lower(), tokens[1:])
        if policy:
            policies.append(policy)
    return policies


def enforced_policies(response: Response) -> list[Policy]:
    """Policies from the header and from ``<meta>``. ``frame-ancestors`` has no effect in ``<meta>``."""
    in_page = parse_policies(meta_contents(response, "http-equiv", "content-security-policy"))
    for policy in in_page:
        policy.pop("frame-ancestors", None)
    return parse_policies(response.values("content-security-policy")) + [policy for policy in in_page if policy]


def check(responses: list[Response]) -> Iterator[tuple[Response, Fact]]:
    for response in relevant(responses):
        if not response.is_html or response.is_redirect:
            continue
        policies = enforced_policies(response)
        if not policies:
            report_only = bool(response.values("content-security-policy-report-only"))
            text = "only a Report-Only policy is sent; it blocks nothing" if report_only else "no Content-Security-Policy"
            yield response, Fact("csp.present", "issue", text)
            for check_id in CHECK_IDS[1:]:
                yield response, Fact(check_id, "not_applicable", "there is no policy to examine")
            continue
        yield response, Fact("csp.present", "pass", "a Content-Security-Policy is enforced")
        for check_id, weaknesses, unrestricted in (
            ("csp.script_src", _script_weaknesses, "scripts are not restricted"),
            ("csp.object_src", _object_weaknesses, "plugins are not restricted (no object-src or default-src)"),
            ("csp.base_uri", _base_weaknesses, "the base address of the page is not restricted (no base-uri)"),
        ):
            # The browser enforces all policies, so a weakness remains only if every policy that has the directive has it.
            found = [weak for policy in policies if (weak := weaknesses(policy)) is not None]
            common = set.intersection(*found) if found else {unrestricted}
            if common:
                yield response, Fact(check_id, "issue", "; ".join(sorted(common)))
            else:
                yield response, Fact(check_id, "pass", "no known weakness in this directive")


def is_broad(sources: list[str]) -> bool:
    return any(source.lower() in _BROAD_SOURCES for source in sources)


def _is_nonce_or_hash(source: str) -> bool:
    # Redaction hides long nonces and hashes. No CSP keyword looks like a masked token.
    return bool(_NONCE_OR_HASH.fullmatch(source)) or (source.startswith("'") and MASK in source)


# Each function returns None if the policy does not restrict this at all.


def _script_weaknesses(policy: Policy) -> set[str] | None:
    sources = policy.get("script-src", policy.get("default-src"))
    if sources is None:
        return None
    keywords = {source.lower() for source in sources}
    trusted = any(_is_nonce_or_hash(source) for source in sources)
    strict = "'strict-dynamic'" in keywords
    found = set()
    if "'unsafe-inline'" in keywords and not trusted and not strict:
        found.add("inline scripts are allowed ('unsafe-inline')")
    if "'unsafe-eval'" in keywords:
        found.add("eval is allowed ('unsafe-eval')")
    if is_broad(sources) and not strict:  # 'strict-dynamic' makes browsers ignore host and scheme sources
        found.add("scripts from any host or from data: are allowed")
    return found


def _object_weaknesses(policy: Policy) -> set[str] | None:
    sources = policy.get("object-src", policy.get("default-src"))
    if sources is None:
        return None
    return {"plugins from any host or from data: are allowed"} if is_broad(sources) else set()


def _base_weaknesses(policy: Policy) -> set[str] | None:
    sources = policy.get("base-uri")  # no fallback to default-src
    if sources is None:
        return None
    return {"any base address is allowed"} if is_broad(sources) else set()
