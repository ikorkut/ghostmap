"""Security checks on responses that were already received (D22). No check sends a request."""

from __future__ import annotations

from ghostmap.checks import cookies, cors, csp, headers
from ghostmap.checks.base import Response, group
from ghostmap.models import CheckResult

MODULES = (headers, csp, cookies, cors)


def run_checks(responses: list[Response]) -> list[CheckResult]:
    """Run every check. Paths that only return the server's default response are left out (D7, D22)."""
    relevant = [response for response in responses if not response.is_default]
    results: list[CheckResult] = []
    for module in MODULES:
        results += group(module.CHECK_IDS, module.check(relevant), module.NOTHING_TO_CHECK)
    return results
