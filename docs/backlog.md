# Backlog

Status: **planned** = part of the challenge work; **after challenge** = not started before the challenge is submitted.

| # | Item | Priority | Status |
|---|---|---|---|
| 1 | Passive JS security observations | high | planned |
| 2 | Core accuracy measurement | high | planned |
| 3 | GhostMap v2: real-world engagements | medium | after challenge |
| 4 | Open-source release | medium | after challenge |
| 5 | Regression module | medium | after challenge |
| 6 | Broader accuracy measurement | medium | after challenge |
| 7 | Authenticated mode and two-account access check | high | planned (after the official passive run) |
| 8 | Static deobfuscation of constant char-code patterns | low | deferred (D37) |

## 1. Passive JS security observations

**Priority:** high · **Status:** planned (after the prober and the basic header checks)

Decision and rules: [D20](decisions.md). Notes for rule (d), constant secrets:

- Preliminary count (2026-12-16, offline, no values recorded): 0 of the 91 external URLs outside `main.js` contain a
  value that `redaction.py` marks as a secret. Service keys are stored in separate constants and joined to the URL at
  runtime: at least 5 in `chunk-efcD3uPo.js` (Infura 1, Alchemy 1, Pocket 1, QuickNode 1, and 1 shared by a list of
  RPC addresses). A rule that looks only at URLs would miss them.
- Many other long constants are not secrets (contract addresses, curve parameters, alphabets), so the rule needs the
  context and not only the shape.
- Check matches against known public library default keys before reporting; report them as low-impact observations
  rather than leaked secrets.

## 2. Core accuracy measurement

**Priority:** high · **Status:** planned (core part of the technical report)

- Build a reference list from Juice Shop's documented vulnerabilities: only those that passive observation can measure.
- Report how many of them GhostMap found, how many it missed, and how many false alarms it raised.

## 3. GhostMap v2: real-world engagements

**Priority:** medium · **Status:** after challenge

- HTTPS support
- Scope loaded from an engagement profile file
- Framework pattern packs (React, Vue, fetch, axios)
- Custom identification headers for bug bounty programs
- Optional proxy support (Burp)

Scope stays locked to the local target until the challenge is submitted.

## 4. Open-source release

**Priority:** medium · **Status:** after challenge

- Positioning against LinkFinder, jsluice and xnLinkFinder: the value is after extraction (classification, safe approved
  probing, soft-404 detection, confidence with rationale, tamper-evident evidence, rules of engagement)
- Accept the output of these tools as input
- pipx and Docker packaging
- SARIF output
- Benchmark against LinkFinder and jsluice on Juice Shop
- MIT or Apache-2.0 license, `CONTRIBUTING.md`, responsible use policy, GitHub Actions CI

**Note (2026-12-18):** Repo was made public on 2026-12-18, before the challenge evaluation; commit history shows the dates.
Delete the backup bundle after 2026-12-22.

## 5. Regression module

**Priority:** medium · **Status:** after challenge

Compare two runs and report new or removed surfaces and lost protections.

## 6. Broader accuracy measurement

**Priority:** medium · **Status:** after challenge

The extended version of item 2: measure the accuracy against Juice Shop's documented vulnerabilities more broadly.

## 7. Authenticated mode and two-account access check

**Priority:** high · **Status:** planned (after the official passive run)

Authenticated mode and two-account access check: optional modes (passive default, --authenticated, --safe-active), each gated by
RoE. In authenticated mode GhostMap uses sessions of two test accounts created by hand and still sends only GET/HEAD. Two-account
check: with account A's session, request resources known to belong to account B (IDs come from B's own session, never guessed) to
detect broken access control (IDOR). No payloads, no password attempts. Measured with a separate reference profile; the frozen
passive reference list does not change. Ask the organiser whether authenticated scanning is in scope.

## 8. Static deobfuscation of constant char-code patterns

**Priority:** low · **Status:** deferred (D37)

Resolve, without running any code, expressions built only from constant pieces: `String.fromCharCode` with integer literals,
`\x`/`\u` escapes, `(N).toString(radix)` with literal number and radix, `.toLowerCase()`/`.toUpperCase()`, joined with `+`.
Everything else (variables, other function calls, arithmetic, `map`/`reverse`) stays `unresolved` with a reason code. Used for
Angular `matcher` routes (find the matcher function in the same file and read its comparisons) and for any constant
`String.fromCharCode` that yields a path. Decoded client routes are inventory only (D12); a decoded server path needs RoE
approval before it is requested. Tests use synthetic JS only; D27 stays in force.

**Note:** Token Sale would likely stay unresolved; an arithmetic interpreter is rejected because it would be a JS engine.
