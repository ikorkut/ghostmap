# Contributors

İdil designed, decided and reviewed every module; code drafting help is listed below.

Each module follows the guide's format. Links point to example commits; the full history is in Git.

## Module: Scope guard and HTTP client

- **Author:** İdil Korkut ([@ikorkut](https://github.com/ikorkut))
- **Files:** `src/ghostmap/scope.py`, `src/ghostmap/http.py`, `docs/rules-of-engagement.md`
- **Contribution:** Target allowlist, GET and HEAD only, central request budget and delay, redirects recorded and never followed; the rules of engagement
- **Commits:** [`5c71e12`](https://github.com/ikorkut/ghostmap/commit/5c71e12), [`a05a789`](https://github.com/ikorkut/ghostmap/commit/a05a789), [`22427dc`](https://github.com/ikorkut/ghostmap/commit/22427dc)

## Module: Collector

- **Author:** İdil Korkut ([@ikorkut](https://github.com/ikorkut))
- **Files:** `src/ghostmap/collector.py`
- **Contribution:** Same-origin script collection and module imports
- **Commits:** [`fb4150e`](https://github.com/ikorkut/ghostmap/commit/fb4150e), [`1fa0ba6`](https://github.com/ikorkut/ghostmap/commit/1fa0ba6)

## Module: JavaScript reader and route extractor

- **Author:** İdil Korkut ([@ikorkut](https://github.com/ikorkut))
- **Files:** `src/ghostmap/jsscan.py`, `src/ghostmap/extractor.py`, `src/ghostmap/redaction.py`
- **Contribution:** Route and API path extraction from JavaScript, classification, masking of secrets
- **Commits:** [`53947c0`](https://github.com/ikorkut/ghostmap/commit/53947c0), [`35d60f6`](https://github.com/ikorkut/ghostmap/commit/35d60f6), [`e0f282f`](https://github.com/ikorkut/ghostmap/commit/e0f282f)

## Module: Probe policy

- **Author:** İdil Korkut ([@ikorkut](https://github.com/ikorkut))
- **Files:** `src/ghostmap/probe_policy.py`, `policy/approved_probes.json`
- **Contribution:** Denylist, review rule, approved requests enforced in code
- **Commits:** [`22427dc`](https://github.com/ikorkut/ghostmap/commit/22427dc), [`231e842`](https://github.com/ikorkut/ghostmap/commit/231e842)

## Module: Prober and fingerprints

- **Author:** İdil Korkut ([@ikorkut](https://github.com/ikorkut))
- **Files:** `src/ghostmap/prober.py`, `src/ghostmap/fingerprint.py`, `src/ghostmap/shapes.py`
- **Contribution:** GET and HEAD observation, canary baselines against soft 404s, JSON field shapes without values
- **Commits:** [`231e842`](https://github.com/ikorkut/ghostmap/commit/231e842), [`1a31fea`](https://github.com/ikorkut/ghostmap/commit/1a31fea), [`29310b1`](https://github.com/ikorkut/ghostmap/commit/29310b1)

## Module: Security checks

- **Author:** İdil Korkut ([@ikorkut](https://github.com/ikorkut))
- **Files:** `src/ghostmap/checks/`, `src/ghostmap/standard_paths.py`
- **Contribution:** Header, CSP, cookie, CORS, information disclosure and redirect checks; standard paths
- **Commits:** [`651f0fe`](https://github.com/ikorkut/ghostmap/commit/651f0fe), [`c0b2dc5`](https://github.com/ikorkut/ghostmap/commit/c0b2dc5), [`2616f65`](https://github.com/ikorkut/ghostmap/commit/2616f65)

## Module: Trust engine

- **Author:** İdil Korkut ([@ikorkut](https://github.com/ikorkut))
- **Files:** `src/ghostmap/trust.py`, `src/ghostmap/assessment.py`, `docs/trust-rules.md`
- **Contribution:** Observation confidence × contextual impact, grouping, remediation; every rule level is İdil's decision
- **Commits:** [`b2de65e`](https://github.com/ikorkut/ghostmap/commit/b2de65e), [`d76a56e`](https://github.com/ikorkut/ghostmap/commit/d76a56e), [`7417d4a`](https://github.com/ikorkut/ghostmap/commit/7417d4a)

## Module: Evidence and command line

- **Author:** İdil Korkut ([@ikorkut](https://github.com/ikorkut))
- **Files:** `src/ghostmap/evidence.py`, `src/ghostmap/cli.py`
- **Contribution:** Hash-chained evidence, `scan` and `verify`, the official run checks
- **Commits:** [`4c90587`](https://github.com/ikorkut/ghostmap/commit/4c90587)

## Module: Data model

- **Author:** İdil Korkut ([@ikorkut](https://github.com/ikorkut))
- **Files:** `src/ghostmap/models.py`
- **Contribution:** Pydantic models for candidates, observations, findings and evidence records
- **Commits:** [`53947c0`](https://github.com/ikorkut/ghostmap/commit/53947c0), [`d76a56e`](https://github.com/ikorkut/ghostmap/commit/d76a56e)

## Module: Report Generator

- **Author:** İdil Korkut ([@ikorkut](https://github.com/ikorkut))
- **Files:** `src/ghostmap/report/`, `src/ghostmap/i18n/`
- **Contribution:** JSON and bilingual HTML reports from sealed evidence, run conditions
- **Commits:** [`b81fe35`](https://github.com/ikorkut/ghostmap/commit/b81fe35), [`29310b1`](https://github.com/ikorkut/ghostmap/commit/29310b1), [`b5e22b0`](https://github.com/ikorkut/ghostmap/commit/b5e22b0)

## Module: Accuracy measurement

- **Author:** İdil Korkut ([@ikorkut](https://github.com/ikorkut))
- **Files:** `src/ghostmap/accuracy/`, `docs/accuracy/`
- **Contribution:** Frozen reference list, `measure`, simulated naive scanners, human verdicts
- **Commits:** [`bd78ec8`](https://github.com/ikorkut/ghostmap/commit/bd78ec8), [`74c93f7`](https://github.com/ikorkut/ghostmap/commit/74c93f7)

## Module: Tests

- **Author:** İdil Korkut ([@ikorkut](https://github.com/ikorkut))
- **Files:** `tests/`
- **Contribution:** Tests for every module, with `respx` and synthetic fixtures; no network
- **Commits:** [`a05a789`](https://github.com/ikorkut/ghostmap/commit/a05a789), [`4c90587`](https://github.com/ikorkut/ghostmap/commit/4c90587)

## AI assistance

Claude (Anthropic) drafted code, tests, documents and the visual design under İdil's direction. Every task, what the AI
generated and what İdil changed or decided is in [AI_USAGE.md](AI_USAGE.md).

## Third-party code

No external source code is copied into `src/`. The short excerpts from OWASP Juice Shop in
[`research/js-analysis.md`](research/js-analysis.md) keep their MIT attribution; libraries and their licenses are listed
in the README under "Sources and credits".

## Team contributions

_To be added._
