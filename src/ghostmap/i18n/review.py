"""All texts side by side, so that a person can review the translation.

``python -m ghostmap.i18n.review > docs/turkce-metinler.md``
"""

from __future__ import annotations

from ghostmap.i18n import load

_GROUPS: tuple[tuple[str | tuple[str, ...], str], ...] = (
    ("finding.", "Bulgu başlıkları ve açıklamaları"),
    ("remediation.", "Çözüm önerileri (T-REM)"),
    ("impact.", "Etki gerekçeleri (T-IMP)"),
    ("confidence.", "Güven gerekçeleri (T-CONF)"),
    (("rationale.", "status.", "norule.", "contribution."), "Diğer gerekçeler"),
    ("ui.", "Arayüz"),
    ("check.", "Kontrol sonuçları"),
    ("note.", "Kontrol notları"),
)


def review_list() -> str:
    english, turkish = load("en"), load("tr")
    lines = [
        "# Türkçe metinler: inceleme listesi",
        "",
        f"Durum: {turkish.status}.",
        "",
        "Bu dosya `tr.json` ve `en.json` dosyalarından üretilir; elle değiştirilmez. Düzeltmeler",
        "`src/ghostmap/i18n/tr.json` dosyasına yazılır. `{fields}` gibi parçaların yerine raporda değer gelir;",
        "bunlara ek eklenmez.",
    ]
    for prefix, title in _GROUPS:
        lines += ["", f"## {title}", "", "| Anahtar | English | Türkçe |", "|---|---|---|"]
        lines += [
            f"| `{key}` | {_cell(text)} | {_cell(turkish.messages[key])} |"
            for key, text in english.messages.items()
            if key.startswith(prefix)
        ]
    return "\n".join(lines) + "\n"


def _cell(text: str) -> str:
    return text.replace("|", "\\|")


if __name__ == "__main__":
    print(review_list(), end="")
