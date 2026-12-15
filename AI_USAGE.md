# AI Usage Log

Record of AI assistance in this project. Each entry: date, module/files, what the AI generated, what İdil changed or decided.

---

## 2026-12-15 — Git setup

- **Module/files:** `.gitignore`, git repository configuration
- **AI generated:**
  - Ran `git init` and created `.gitignore` with `.venv/`, `__pycache__/`, `*.pyc`, `.pytest_cache/`, `evidence/raw/`, `research/js/`, `.env`.
  - Committed `.gitignore` and `CLAUDE.md` as `chore: add project rules and gitignore`, renamed the branch to `main`, added `origin` (`https://github.com/ikorkut/ghostmap.git`).
  - Created this `AI_USAGE.md` file.
- **İdil changed/decided:**
  - Specified the `.gitignore` entries, commit message, branch name and remote URL.
  - Provided the git identity (user.name / user.email) when asked.
  - Reviewed `git status` and approved the commit before it was made.
  - Ran the first `git push` herself to enter GitHub credentials.
  - Decided to remove the AI `Co-Authored-By` trailer from the commit; the commit was amended and force-pushed.

## 2026-12-15 — scope.py (R1)

- **Module/files:** `src/ghostmap/scope.py`, `src/ghostmap/__init__.py`, `tests/test_scope.py`, `pyproject.toml`
- **AI generated:**
  - `scope.py`: `check_url` (allowlist `http://127.0.0.1:3000` / `http://localhost:3000`, explicit port required, rejects user info, whitespace/control characters and backslashes), `check_method` (GET/HEAD only), `check_redirect` (resolves relative `Location`, returns a recorded `RedirectCheck`, never follows), `RequestBudget` (default 150), `RateLimiter` (default 0.2 s, injectable clock/sleep), `ScopeGuard.before_request` (method → URL → budget → rate limit; rejected requests use no budget).
  - 73 offline unit tests (positive, negative, parser tricks, invalid port, redirects, budget exhaustion, rate-limit timing with a fake clock).
  - Minimal `pyproject.toml` (Python >= 3.11, dev dependency `pytest==9.1.1`, pytest `pythonpath = src`).
- **İdil changed/decided:**
  - Decided that alternative loopback spellings (`127.1`, `[::1]`, `localhost.`) stay rejected: a narrow allowlist of two known spellings is safer and provable than recognising equivalent forms. Rationale added to the `scope.py` module docstring.
  - Decided that the GET/HEAD method check stays in `scope.py`: scope covers not only "where" but also "what may I do". Rationale added to the module docstring.
  - Asked for explicit tests for a protocol-relative redirect (`//evil.com/x` → out of scope) and a relative redirect (`/rest/x` → resolved, in scope); AI added `test_check_redirect_protocol_relative_is_out_of_scope` and `test_check_redirect_relative_path_resolves_against_current_url`. No code change was needed.

## 2026-12-15 — http.py

- **Module/files:** `src/ghostmap/http.py`, `tests/test_http.py`, `pyproject.toml`, `.gitignore`
- **AI generated:**
  - `GhostMapClient`: the only place requests are sent. Calls `ScopeGuard.before_request` before every request; `follow_redirects=False`; `trust_env=False` (environment proxies ignored); cookies cleared after every request; default timeout 10 s; fixed `User-Agent`.
  - `HttpResult`: method, url, status, headers as a list of pairs (keeps repeated `Set-Cookie`), body, elapsed time, and `redirect` (`RedirectCheck` for 301/302/303/307/308, `None` otherwise; 304 is not a redirect).
  - `RequestFailedError` for timeouts / connection errors; a failed request still counts against the budget.
  - 29 respx-mocked tests; the cookie test was verified by temporarily removing `cookies.clear()` (test failed as expected, code restored).
  - Pinned `httpx==0.28.1` (runtime) and `respx==0.23.1` (dev); created `.venv` and installed with `pip install -e '.[dev]'`; added `*.egg-info/` to `.gitignore`.
- **İdil changed/decided:**
  - Approved adding `httpx` and `respx`.
  - Failed requests keep counting against the budget (every attempt loads the target; the budget exists to stop uncontrolled automation). New rule: `http.py` never retries; retrying is the caller's decision and each attempt uses budget.
  - Cookies keep being cleared after every request (independent observations; the tool must never act logged in); `Set-Cookie` stays recorded in `HttpResult`.
  - Split timeout into connect (3 s) and read (10 s), both configurable for the future CLI. Timeouts / connection errors will map to `inconclusive` in the report (noted in `RequestFailedError` docstring).
  - New: response body size limit (default 10 MiB, configurable); over the limit the request fails with a dedicated error instead of truncating.
- **AI generated (follow-up):**
  - Explicit `httpx.HTTPTransport(retries=0)`; `httpx.Timeout(connect, read, write=read, pool=connect)`; streaming body read with `ResponseTooLargeError(RequestFailedError)`, counted after decompression; decisions recorded in the module docstring.
  - 18 more tests (122 total). Mutation checks: removing the size check failed 2 tests; `retries=3` initially passed the mocked retry test (httpx retries below the respx layer), so a configuration test on the transport was added, which then failed as expected.
