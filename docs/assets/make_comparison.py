"""Draw the README comparison card: a naive scanner's alerts vs GhostMap's reports.

Standard library only. Update the numbers after each official run, for example:
    python docs/assets/make_comparison.py --naive 184 --naive-false 60 \
        --findings 10 --potential 1 --run trial-3 --development
It writes comparison.en.svg and comparison.tr.svg next to this file.
"""
import argparse
from pathlib import Path

BG, CARD, LINE = "#15122B", "#1D1940", "#3A3466"
INK, MUTED, LAV, MINT, CORAL, DIM = "#F4F1FF", "#B8B2D6", "#B9A6FF", "#7CF5C8", "#FF8A9A", "#4A4280"
FONT = "Inter, 'Segoe UI', system-ui, -apple-system, Roboto, sans-serif"
GHOST = "M12 2C6.5 2 4 6 4 11v12l2.7-2 2.6 2 2.7-2 2.7 2 2.6-2L20 23V11c0-5-2.5-9-8-9z"

TEXT = {
    "en": {
        "title": "Same app, same run: which list would you rather read?",
        "naive": "Naive scanner",
        "naive_sub": "alerts",
        "naive_false": "{n} disproved as false alarms",
        "naive_other": "{n} other alerts, many of them duplicates",
        "gm": "GhostMap",
        "gm_sub": "reports",
        "gm_find": "{n} findings",
        "gm_pot": "{n} potential (a human confirms)",
        "gm_false": "0 false alarms",
        "run": "Run: {run}",
        "dev": " (development)",
    },
    "tr": {
        "title": "Aynı uygulama, aynı tarama: hangi listeyi okumak istersin?",
        "naive": "Naif tarayıcı",
        "naive_sub": "uyarı",
        "naive_false": "{n} tanesi yanlış alarm çıktı",
        "naive_other": "{n} diğer uyarı, çoğu tekrar",
        "gm": "GhostMap",
        "gm_sub": "rapor",
        "gm_find": "{n} bulgu",
        "gm_pot": "{n} olası bulgu (insan doğrular)",
        "gm_false": "0 yanlış alarm",
        "run": "Tarama: {run}",
        "dev": " (geliştirme)",
    },
}


def t(x, y, s, size, fill=INK, weight=400, anchor="start"):
    s = s.replace("&", "&amp;").replace("<", "&lt;")
    return (f'<text x="{x}" y="{y}" font-family="{FONT}" font-size="{size}" '
            f'font-weight="{weight}" fill="{fill}" text-anchor="{anchor}">{s}</text>')


def big(x, y, n, label, color):
    return (f'<text x="{x}" y="{y}" font-family="{FONT}" font-size="64" font-weight="700" fill="{color}">{n}'
            f'<tspan dx="14" font-size="26" font-weight="400" fill="{MUTED}">{label}</tspan></text>')


def ghost(x, y, scale, solid):
    if solid:
        return (f'<g transform="translate({x} {y}) scale({scale})"><path d="{GHOST}" fill="{INK}"/>'
                f'<circle cx="9.5" cy="11" r="1.5" fill="{BG}"/><circle cx="14.5" cy="11" r="1.5" fill="{BG}"/></g>')
    return (f'<g transform="translate({x} {y}) scale({scale})"><path d="{GHOST}" fill="none" stroke="{MINT}" '
            f'stroke-width="1.6" stroke-dasharray="2.5 2"/></g>')


def card(lang, naive, naive_false, findings, potential, run, dev):
    L = TEXT[lang]
    W, H = 1280, 590
    o = [f'<rect width="{W}" height="{H}" rx="28" fill="{BG}"/>',
         t(48, 70, L["title"], 30, INK, 600)]

    # left: naive scanner dots
    lx, ly = 48, 104
    o.append(f'<rect x="{lx}" y="{ly}" width="660" height="430" rx="22" fill="{CARD}" stroke="{LINE}"/>')
    o.append(t(lx + 32, ly + 56, L["naive"], 26, MUTED, 600))
    o.append(big(lx + 32, ly + 120, naive, L["naive_sub"], CORAL))
    cols, gapd, r = 26, 22, 7.5
    dx, dy = lx + 40, ly + 160
    for i in range(naive):
        cx = dx + (i % cols) * gapd
        cy = dy + (i // cols) * gapd
        o.append(f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="{CORAL if i < naive_false else DIM}"/>')
    rows = (naive + cols - 1) // cols
    leg_y = dy + rows * gapd + 18
    o.append(f'<circle cx="{lx + 40}" cy="{leg_y - 7}" r="7.5" fill="{CORAL}"/>')
    o.append(t(lx + 58, leg_y, L["naive_false"].format(n=naive_false), 20, INK))
    o.append(f'<circle cx="{lx + 40}" cy="{leg_y + 25}" r="7.5" fill="{DIM}"/>')
    o.append(t(lx + 58, leg_y + 32, L["naive_other"].format(n=naive - naive_false), 20, MUTED))

    # right: GhostMap ghosts
    rx, ry = 732, 104
    total = findings + potential
    o.append(f'<rect x="{rx}" y="{ry}" width="500" height="430" rx="22" fill="#173A33" stroke="{MINT}" stroke-width="2"/>')
    o.append(t(rx + 32, ry + 56, L["gm"], 26, MINT, 600))
    o.append(big(rx + 32, ry + 120, total, L["gm_sub"], MINT))
    per_row, step = 8, 54
    for i in range(total):
        gx = rx + 34 + (i % per_row) * step
        gy = ry + 152 + (i // per_row) * 64
        o.append(ghost(gx, gy, 1.9, i < findings))
    grows = (total + per_row - 1) // per_row
    gy0 = ry + 152 + grows * 64 + 22
    o.append(ghost(rx + 32, gy0 - 20, 1.0, True))
    o.append(t(rx + 62, gy0, L["gm_find"].format(n=findings), 20, INK))
    o.append(ghost(rx + 32, gy0 + 12, 1.0, False))
    o.append(t(rx + 62, gy0 + 32, L["gm_pot"].format(n=potential), 20, MUTED))
    o.append(t(rx + 32, gy0 + 72, L["gm_false"], 24, MINT, 700))

    o.append(t(W - 48, H - 22, L["run"].format(run=run) + (L["dev"] if dev else ""), 16, MUTED, 400, "end"))
    body = "\n  ".join(o)
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" '
            f'role="img" aria-label="{L["title"]}">\n  {body}\n</svg>\n')


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--naive", type=int, required=True)
    p.add_argument("--naive-false", type=int, required=True)
    p.add_argument("--findings", type=int, required=True)
    p.add_argument("--potential", type=int, required=True)
    p.add_argument("--run", required=True, help="run name, e.g. trial-3")
    p.add_argument("--development", action="store_true", help="mark the run as a development run")
    a = p.parse_args()
    here = Path(__file__).parent
    for lang in ("en", "tr"):
        (here / f"comparison.{lang}.svg").write_text(
            card(lang, a.naive, a.naive_false, a.findings, a.potential, a.run, a.development), encoding="utf-8")


if __name__ == "__main__":
    main()
