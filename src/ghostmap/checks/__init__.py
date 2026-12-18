"""Security checks on responses that were already received (D22). No check sends a request."""

from __future__ import annotations

from collections.abc import Collection

from ghostmap.checks import cookies, cors, csp, disclosure, headers, redirect
from ghostmap.checks.base import Response, group
from ghostmap.models import CheckResult

MODULES = (headers, csp, cookies, cors, disclosure, redirect)


def run_checks(responses: list[Response], failed: Collection[str] = ()) -> list[CheckResult]:
    """Run every check. Each module decides which responses it judges.

    ``failed``: request targets with a failed attempt. Only the redirect check needs them: a failed attempt has no
    response, and that check must not judge a destination from one answer.
    """
    results: list[CheckResult] = []
    for module in MODULES:
        facts = redirect.check(responses, failed) if module is redirect else module.check(responses)
        results += group(module.CHECK_IDS, facts, module.NOTHING_TO_CHECK)
    return results
