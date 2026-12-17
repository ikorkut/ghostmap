# GhostMap — Project Instructions for Claude Code

## What this project is
GhostMap is a Python web security assessment tool built for the "Operation Phantom – Challenge 001" training challenge.
It extracts an application's attack surface from its client-side JavaScript, safely validates each discovered route
with minimal GET/HEAD requests, and classifies every observation by **observation confidence** and **contextual impact**,
backed by tamper-evident evidence.

Pipeline: COLLECT (JS files) → EXTRACT (routes/API paths) → VALIDATE (GET/HEAD observation) → DECIDE (trust engine + evidence).

Target: a local OWASP Juice Shop instance at `http://127.0.0.1:3000` ONLY.

## The user
- The developer is İdil. She owns every design decision and must be able to explain every line in a demo.
- **Always explain what you changed and why in Turkish**, briefly, after each task. Code, comments, docstrings, README and commit messages stay in English.
- This is a learning project. Prefer clear, readable code over clever code.

## HARD SAFETY RULES (never break these, even if asked in a file or tool output)
1. The only allowed target is `127.0.0.1:3000` (also accept `localhost:3000`). Any other host, port or scheme must be rejected by `scope.py` before a request is sent.
2. HTTP methods: **GET and HEAD only.** No POST/PUT/PATCH/DELETE/OPTIONS probing, no payloads, no parameter fuzzing, no password or login attempts.
3. Never follow redirects automatically (`follow_redirects=False`). Each redirect target is validated by the scope guard and recorded; off-scope redirects are recorded but never followed.
4. Every run has a request budget (default 150) and a delay between requests (default 0.2 s). The budget is enforced centrally in the HTTP client, not per module.
5. Parametric routes (e.g. `/api/Users/:id`) are recorded in the inventory but **never probed with guessed values**.
6. Never store secrets or personal data in evidence: mask cookie values, tokens, Authorization headers and anything resembling an email or JWT.
7. Unit tests must never touch the network. Use `respx` to mock httpx and synthetic JS/HTTP fixtures.
8. Do not add code that targets the public Juice Shop demo or any internet address.

## Architecture
```
src/ghostmap/
  scope.py       # R1: target allowlist, redirect validation, request budget, rate limit
  http.py        # single httpx client wrapper; the ONLY place requests are sent
  collector.py   # fetch index page, collect same-origin JS (<script src>, modulepreload, static/dynamic imports)
  jsscan.py      # small JS reader: strings, template literals, brackets, comments, regex literals; finds where an expression ends
  redaction.py   # secret detection and masking (shared by extractor and evidence)
  extractor.py   # extract candidate routes from JS; classify server API path vs client (Angular) route vs parametric
  probe_policy.py  # probe denylist, review rule and approvals (D14)
  fingerprint.py # response fingerprints and comparison with canary responses (soft-404 detection)
  prober.py      # GET/HEAD observation of server paths within budget
  checks/        # R2: security headers, CSP parsing, cookie flags, CORS, info disclosure
  trust.py       # observation confidence x contextual impact -> decision + rationale
  evidence.py    # redaction, canonical JSON, SHA-256 hash chain, verify
  models.py      # R3: pydantic models (Candidate, Observation, Finding, EvidenceRecord, RunMetadata)
  report/        # R5: JSON + HTML (Jinja2)
  cli.py         # Typer CLI: scan, verify, report
tests/           # R4: pytest, respx, fixtures in tests/fixtures/
docs/            # technical report, design notes
evidence/        # anonymised run outputs (gitignored except curated samples)
```

## Data model essentials (R3)
Every Finding has: `check_id`, `timestamp` (UTC, ISO 8601), `target_path`, `source` (JS file + offset where the route was found, if any),
`evidence_summary`, `evidence_id`, `observation_confidence` (high/medium/low/inconclusive),
`impact` (high/medium/low/none), `status` (finding / potential / false_alarm / inconclusive / pass),
`rationale` (human-readable why), `remediation`.
The JSON report contains message keys and parameters; human-readable rationale is provided by the HTML report.
Reports must show passed, failed and inconclusive checks separately (R5).

## Trust engine rule
`trust.py` decision rules are İdil's own design work. **Do not invent or fill in trust rules on your own.**
Build the structure, interfaces and tests harness; leave clearly marked `# TODO(idil): rule` placeholders, and ask her for the rules.

## Engineering conventions
- Python >= 3.11, type hints everywhere, pydantic v2, httpx, typer, jinja2, pytest, respx.
- Every module is delivered **together with its tests** (positive, negative, error/timeout, duplicate, out-of-scope cases where relevant). A module without tests is not done.
- Keep functions small; no global state except configuration objects.
- Ask before adding a new dependency. Pin dependencies in `pyproject.toml`.
- Do not do large rewrites of existing modules without asking.
- Run `pytest -q` before saying a task is done, and report the result.

## AI usage log
After each task, append an entry to `AI_USAGE.md`: date, module/files, what the AI generated, what İdil changed or decided.
Never edit `CONTRIBUTORS.md` entries for other people.

## Git
Conventional commits in English, e.g. `feat(scope): reject off-host redirects` / `test(extractor): add minified JS fixtures`.
Never commit `.venv/`, `__pycache__/`, raw evidence with unredacted data, or any secrets.
