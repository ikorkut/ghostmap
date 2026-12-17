"""Sentences in English and Turkish (D24). Everything else in GhostMap uses keys and parameters.

A missing text, a missing parameter or an unknown one is an error. A report never shows an empty or raw key.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from importlib.resources import files
from typing import Literal

from ghostmap.models import Message

Language = Literal["en", "tr"]
LANGUAGES: tuple[Language, ...] = ("en", "tr")
_PLACEHOLDER = re.compile(r"\{([a-z_]+)\}")

# ("text", sentence part) or ("value", parameter). The report escapes and marks them differently.
Part = tuple[Literal["text", "value"], str]


class TranslationError(KeyError):
    """A text or a parameter is missing."""


@dataclass(frozen=True)
class Catalogue:
    language: Language
    status: str  # who wrote and who reviewed the texts
    messages: dict[str, str]
    notice: str = ""  # shown at the end of the report, for example while the texts are a draft
    pending_review: frozenset[str] = frozenset()  # keys added after the last review

    def parts(self, message: Message) -> list[Part]:
        text = self.messages.get(message.key)
        if text is None and "count" in message.params:
            text = self.messages.get(f"{message.key}.{'one' if message.params['count'] == 1 else 'other'}")
        if not text:
            raise TranslationError(f"{self.language}: no text for {message.key}")
        if placeholders(text) != set(message.params):
            raise TranslationError(f"{self.language}: the parameters of {message.key} do not fit")
        found: list[Part] = []
        for index, piece in enumerate(_PLACEHOLDER.split(text)):
            if index % 2:
                value = message.params[piece]
                found.append(("value", ", ".join(value) if isinstance(value, list) else str(value)))
            elif piece:
                found.append(("text", piece))
        return found

    def text(self, message: Message) -> str:
        return "".join(value for _, value in self.parts(message))


def placeholders(text: str) -> set[str]:
    return set(_PLACEHOLDER.findall(text))


def load(language: Language) -> Catalogue:
    content = json.loads((files(__package__) / f"{language}.json").read_text(encoding="utf-8"))
    about = content["_meta"]
    return Catalogue(
        language, about["status"], content["messages"], about.get("notice", ""), frozenset(about.get("pending_review", ()))
    )
