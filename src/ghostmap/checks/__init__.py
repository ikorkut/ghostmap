"""Security checks on responses that were already received (D22). No check sends a request."""

from __future__ import annotations

from ghostmap.checks import cookies, cors, csp, disclosure, headers
from ghostmap.checks.base import Response, group
from ghostmap.models import CheckResult

MODULES = (headers, csp, cookies, cors, disclosure)


def run_checks(responses: list[Response]) -> list[CheckResult]:
    """Run every check. Each module decides which responses it judges."""
    results: list[CheckResult] = []
    for module in MODULES:
        results += group(module.CHECK_IDS, module.check(responses), module.NOTHING_TO_CHECK)
    return results
