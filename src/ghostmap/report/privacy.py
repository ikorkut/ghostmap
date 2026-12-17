"""Last check before a report is written. The model already leaves out bodies, header values, titles and code.

If something that looks like a secret is found, no report is written. Masking it silently would hide a mistake
in an earlier layer. The error names the place, never the value.
"""

from __future__ import annotations

import re
from typing import Any

from ghostmap.redaction import EMAIL_PATTERN, JWT_PATTERN, mask_text

# Long values that GhostMap writes itself.
_OWN_HASHES = frozenset({"head_hash", "scan_commit", "report_commit", "reference_sha256"})
# Also written by GhostMap itself: canary addresses, and the placeholder for a value that the code adds while running.
_OWN_TEXT = re.compile(r"ghostmap-canary-[0-9a-f]{16}|(?<==)\{dynamic\}(?=&|$)")


class PrivacyError(ValueError):
    """The report contains something that looks like a secret or personal data."""


def check_data(value: Any, place: str = "report") -> None:
    if isinstance(value, dict):
        for name, item in value.items():
            check_data(name, f"{place} (a field name)")
            if name not in _OWN_HASHES:
                check_data(item, f"{place}.{name}")
    elif isinstance(value, list):
        for index, item in enumerate(value):
            check_data(item, f"{place}[{index}]")
    elif isinstance(value, str):
        text = _OWN_TEXT.sub("", value)
        if mask_text(text) != text:
            raise PrivacyError(f"not written: {place} looks like a secret or personal data")


def check_text(text: str) -> None:
    """The finished file, including the fixed texts."""
    if JWT_PATTERN.search(text) or EMAIL_PATTERN.search(text):
        raise PrivacyError("not written: a finished file contains something like a token or an e-mail address")
