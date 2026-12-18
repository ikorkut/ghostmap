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

## 2026-12-15 — Research: route/API extraction from Juice Shop JS

- **Module/files:** `research/js-analysis.md` (report), `research/js/` (downloaded files, gitignored). Nothing under `src/`.
- **AI generated:**
  - Fetched `/`, `polyfills.js`, `scripts.js`, `main.js` from the local Juice Shop with `GhostMapClient` (GET only, budget 10; 4 requests used). One-off scripts lived in a temporary folder, not in the repo.
  - Offline analysis: four API call patterns (service `host` base + suffix, `hostServer+` concatenation, `${this.hostServer}` templates, appended IDs), Angular route array with `useHash`, parametric forms, custom/obfuscated matchers, no source maps, 12 module/lazy chunks not visible via `<script src>`, regex precision and false positives.
- **İdil changed/decided:**
  - Defined the research scope: GET only, at most 10 requests, no code under `src/`, report in English.

## 2026-12-15 — Design decisions (docs/decisions.md)

- **Module/files:** `docs/decisions.md`
- **AI generated:** Wrote decisions D1–D8 in Decision / Rationale / Consequences form from İdil's list; proposed a depth definition, counting the index page in the collector budget, and several consequences (skipped-reference records, constant-query handling, GET on multi-method paths, comparing the source map response with soft-404 fingerprints).
- **İdil changed/decided:**
  - All eight decisions (collector limits, context-based classification, pattern A order and confidence, parametric normalisation, inventory-only non-GET endpoints, one source map request, soft-404 canaries, budget split).
  - Corrected D4: constant query values are stored and probed as written; dynamic values are never stored; secret-looking constants are masked and not probed.
  - Depth: `<script src>` = 0; the index page counts toward the collector's 25 requests. D7 hash question deferred to the prober stage.
  - Added to D1: modulepreload as depth 0, strict same origin (localhost ≠ 127.0.0.1), `.mjs` accepted, soft-404 content-type check, file content excluded from serialisation.

## 2026-12-15 — collector.py

- **Module/files:** `src/ghostmap/collector.py`, `tests/test_collector.py`, `pyproject.toml`
- **AI generated:**
  - `collect()` with BFS over `<script src>` / `modulepreload` (depth 0) and static/dynamic imports; strict same-origin, `.js`/`.mjs`, depth ≤ 2, ≤ 25 collector requests including the index; JavaScript content-type check; redirects/non-200/failed requests recorded as skipped; global budget respected.
  - Pydantic models `CollectorLimits`, `CollectedFile`, `SkippedReference`, `CollectionResult`; `content` and `index_html` use `Field(exclude=True, repr=False)`.
  - `_SPECIFIER_SHAPE` filter, added after an offline check on the saved real `main.js` found 3 false-positive "imports" spanning two string literals; covered by a synthetic test.
  - 42 synthetic tests (164 total). Six mutation checks (content-type, depth, origin, serialisation, file limit, dedup) each made tests fail.
  - Pinned `pydantic==2.13.5`.
- **İdil changed/decided:** modulepreload at depth 0; strict origin; add pydantic now (pinned); soft-404 content-type rule with test; exclude content from serialisation with test; accept `.mjs`.
- **Follow-up (İdil decided):** Accept five JavaScript content types (`application/javascript`, `text/javascript`, `application/x-javascript`, `text/ecmascript`, `application/ecmascript`, with charset); D1 risk note updated; tests extended (171 total). Added an MIT source note to `research/js-analysis.md` (license header taken from the served `index.html`). `docs/aciklamalar.md` is now committed as İdil's learning log, with her e-mail address removed.

## 2026-12-15 — Git history e-mail rewrite

- **Module/files:** git history (all 6 commits), `docs/aciklamalar.md`
- **AI generated:** Backup bundle outside the repo; `git filter-branch --env-filter` changing only author/committer e-mail on `main`; pre-push checks (no old address in commits/files/messages, empty diff, same commit count, same dates and messages); `--force-with-lease` push and fetch verification; old→new hash mapping table and a backup deletion reminder in `docs/aciklamalar.md`.
- **İdil changed/decided:** Switch to the GitHub noreply address and rewrite history; approved the plan and the push after reviewing the check output; keep old log entries unchanged and add a mapping table; delete the backup one week after verification; no GitHub Support cache purge (private repo); enabled GitHub e-mail privacy settings.

## 2026-12-15 — extractor.py step 1 (with jsscan.py, redaction.py, models.py)

- **Module/files:** `src/ghostmap/{jsscan,redaction,models,extractor}.py`, `tests/test_{jsscan,redaction,models,extractor}.py`, `docs/decisions.md` (D9–D12), `CLAUDE.md` (architecture), `research/js-analysis.md` (dated correction)
- **AI generated:**
  - Extractor plan (context regex + `jsscan` expression reader + normalisation + dedup); offline checks on the saved `main.js` that found the missed `${L$.hostServer}` calls and showed that 59 of 94 HTTP calls depend on pattern A.
  - Implementation of step 1; pattern A calls and local variables recorded as `unresolved`.
  - Fixes found in an offline run on the real `main.js`: hash-routing links (`/#/x`) are client routes; `https://` alone is noise (`incomplete_url`).
  - 157 synthetic tests (328 total); one always-true test and one wrong boundary test were found and fixed; seven mutation checks each made tests fail.
  - jsscan measurement on the real `main.js` (offline, not a test): 290/0 in extractor contexts; 43 of 28,294 call positions unreadable (42 length limit, 1 measurement artefact); 393/393 class bodies balanced.
- **İdil changed/decided:** D9–D12 (step order; secret rule with URL exception; `/redirect?to=` probed once, never with own values; confidence-ordered probing later; Angular parameter names kept; i18n parametric candidate without invented file names; matcher routes as "detected but path not extractable"; `jsscan.py` and `redaction.py` as modules; CLAUDE.md architecture update; research correction as a dated note; jsscan measurement on real `main.js`).

## 2026-12-16 — extractor.py step 2 (pattern A, service bases)

- **Module/files:** `src/ghostmap/{extractor,jsscan,models}.py`, `tests/test_{extractor,jsscan}.py`, `docs/decisions.md` (D13), `docs/backlog.md`, `docs/aciklamalar.md`
- **AI generated:**
  - Spot-check table of 12 candidates with grep commands, without a verdict.
  - Regression test for service bases, written first and seen failing on the old code; one old test that expected the wrong behaviour was corrected.
  - Pattern A: class scopes, service bases, `this.host` and local variable resolution, `unresolved` reasons; `enclosing_braces()` in `jsscan.py`.
  - 25 more tests (353 total); eight mutation checks each made tests fail; independent regex comparison of 59 `this.host` calls on the real `main.js` (offline) showed no differences.
- **İdil changed/decided:** Did the manual spot check (11 correct, 1 wrong) and found that service bases were hidden as noise; decided D13 (`server_api` + `service_base`, not probed unless called, visible as `unresolved`); started the backlog.

## 2026-12-16 — probe policy (D14)

- **Module/files:** `src/ghostmap/{probe_policy,models}.py`, `tests/test_{probe_policy,models}.py`, `docs/decisions.md` (D14), `docs/aciklamalar.md`
- **AI generated:** Suggested keeping GET requests with possible side effects off the probe list; implemented the denylist, the `needs_review` rule and the approval table; 27 tests (380 total) and six mutation checks, all caught; one existing test value renamed because it contained an action word.
- **İdil changed/decided:** Two-layer design, first denylist entry with its rationale, the word list, manual approval, and the review of the full probe list before `prober.py` (rules of engagement).

## 2026-12-16 — rules of engagement and runtime params (D15)

- **Module/files:** `docs/rules-of-engagement.md`, `src/ghostmap/{probe_policy,models,extractor}.py`, `tests/test_{probe_policy,extractor}.py`, `docs/decisions.md` (D14 update, D15), `docs/aciklamalar.md`
- **AI generated:** Candidate list with a reason for each entry; flagged names that suggest side effects and the GET calls that pass runtime `params`; `has_runtime_params` and the automatic report note; 19 more tests (399 total) and five mutation checks, all caught; draft of the rules of engagement.
- **İdil changed/decided:** Reviewed and approved the probe list (34 requests); added `saveLoginIp` and `repeat-notification` to the denylist; extended the word list; approved three requests by hand with reasons; params are omitted and noted, never invented; the official run is done with the external network switched off.

## 2026-12-16 — approved probe list in code (D16)

- **Module/files:** `policy/approved_probes.json`, `src/ghostmap/probe_policy.py`, `tests/test_approved_probes.py`, `docs/{decisions,rules-of-engagement,aciklamalar}.md`, `CLAUDE.md` (architecture line)
- **AI generated:** Pointed out that the list was only enforced on paper; the JSON file, its strict loader, the request and hash checks, and tests that compare the document, the JSON file and the code tables.
- **İdil changed/decided:** Enforce the approval in code as defense in depth; machine-readable file with reasons and hash; `not_approved` and "re-approval required" results; the CLAUDE.md line.

## 2026-12-16 — prober.py and fingerprint.py (D7, D8, D16, D17)

- **Module/files:** `src/ghostmap/{prober,fingerprint}.py` (new), `src/ghostmap/{models,probe_policy,http,scope,collector,redaction}.py`, `policy/approved_probes.json`, tests for each, `docs/{decisions,rules-of-engagement,aciklamalar}.md`, `CLAUDE.md` (architecture line)
- **AI generated:**
  - Prober plan with options and recommendations; implementation of the approved plan.
  - Two bugs found and fixed on the way: a body with broken compression (`http.py`) and an unparseable `Location` header (`scope.py`) would have crashed a scan.
  - 101 more tests (517 total). 27 mutation checks: 25 caught at once; tests were added for the 2 missed ones (approved but blocked by the rules; index content type), which are now caught.
- **İdil changed/decided:** Approved the plan (6 opening canaries, match definition with 5% for `similar`, two passes, JSON field names without values, stop conditions, separate module); added the manifest of all JavaScript files as the scope of the approval and the closing canaries with the drift warning; new candidates from other files are reviewed before the official run.

## 2026-12-16 — pre-run, full manifest, extractor fixes (D18)

- **Module/files:** `src/ghostmap/{extractor,models}.py`, `tests/test_{extractor,models}.py`, `policy/approved_probes.json`, `docs/{decisions,rules-of-engagement,backlog,aciklamalar}.md`
- **AI generated:** Pre-run of collector and extractor (19 GET requests, approved by İdil beforehand); manifest and list of 115 new candidates; found the missing `fetch` support, the wrong client routes and the wrong note; implemented the fixes; 23 more tests (540 total) and nine mutation checks, all caught; automatic comparison showing the same 34 approved requests; offline count of secret-like values without printing them.
- **İdil changed/decided:** Approved the manifest of 18 files and rejected one new candidate; the re-approval note for a different Juice Shop version; `unclassified` as a separate category; the rule for the runtime params note; asked for the count as input for the backlog.

## 2026-12-16 — evidence.py and cli.py (D19), passive JS observations decision (D20)

- **Module/files:** `src/ghostmap/{evidence,cli}.py` (new), `src/ghostmap/{models,prober}.py`, `tests/test_{evidence,cli}.py`, `pyproject.toml` (`typer==0.29.3`, `ghostmap` command), `docs/{decisions,backlog,rules-of-engagement,aciklamalar}.md`
- **AI generated:** Plan; hash chain with canonical JSON, seal, late redaction and `verify`; `scan` and `verify` commands; 102 more tests (642 total); 29 mutation checks, which showed two missing tests (added) and one redundant check (removed); text of D19, D20 and the backlog.
- **İdil changed/decided:** Approved the plan and `typer`; late redaction as a visible warning with a count; head hash in git and outside the repository for the official run; `--official` refuses with internet access or uncommitted changes; deletion of the pre-run folder after the trial run; the 4 rules and the wording of the passive JS observations; content and order of the backlog.
- **Follow-up (İdil decided):** Pin indirect dependencies too (`requirements.lock`, D21; tested in a fresh environment) and note it in the README; add "Core accuracy measurement" to the backlog as item 2. The AI wrote a first short `README.md`, because none existed.

## 2026-12-16 — review of the first trial run

- **Module/files:** `src/ghostmap/{models,fingerprint}.py`, `tests/test_fingerprint.py`, `docs/{decisions,story-notes,aciklamalar}.md`
- **AI generated:** Offline analysis of the trial evidence, including the effect of other `similar` thresholds; types and emptiness of JSON fields; no reference for `different`; 17 more tests (659 total); six mutation checks, one of which showed a missing test (added); first version of the story notes.
- **İdil changed/decided:** Ran the trial scan; keeps 5% and records honestly that it is not validated on this target; emptiness instead of only types, and never the length of a value; JavaScript copies belong in `research/js/`, not in the evidence folder; the story notes and their first entries.

## 2026-12-16 — security checks, first group (D22)

- **Module/files:** `src/ghostmap/checks/` (new: `base`, `headers`, `csp`, `cookies`, `cors`), `src/ghostmap/{models,collector,evidence,cli}.py`, `tests/test_{checks,cli,collector,evidence}.py`, `README.md`, `docs/{decisions,story-notes,aciklamalar}.md`
- **AI generated:** Plan; checks with grouped results; masked index headers in the collector; `check` records and their verification; 83 more tests (742 total); 18 mutation checks, one of which showed a weak test (tightened); an offline run on the trial evidence. A mistake in the AI's first CSP version (two policies together could give a wrong `pass`) was found in review and fixed.
- **İdil changed/decided:** Checks only observe, judgement belongs to `trust.py`; no `Origin` header, reported as a limitation; context text for `*` without credentials; list of sensitive fields, cache rule and separate captcha rule (second group); canary error pages are examined for stack traces; order and two commits.

## 2026-12-16 — security checks, second group (D22)

- **Module/files:** `src/ghostmap/checks/{disclosure,offline}.py` (new), `src/ghostmap/checks/{__init__,base,headers,csp,cookies,cors}.py`, `src/ghostmap/{cli,fingerprint}.py`, `tests/test_{disclosure,offline}.py` (new), `tests/test_{checks,cli,fingerprint}.py`, `README.md`, `docs/{decisions,story-notes,aciklamalar}.md`
- **AI generated:** Disclosure checks; reading stored evidence for offline checks; record of JSON fields that are too deep; 112 more tests (854 total); 26 mutation checks, one of which showed a missing test (added); an offline run on the trial evidence.
- **İdil changed/decided:** Pointed out that using the canary's headers for the index page is an inference: it must be marked in the results, used only when the headers are missing, and never for an official run. Asked for the CSP mistake in the story notes. Replaced the AI's proposal of a single exception for `securityAnswer` with a general rule (split names into words, compare the last one or two) and kept `privacyContactEmail` out as a public address. Runs `trial-2`.

## 2026-12-16 — review of the second trial run

- **Module/files:** `src/ghostmap/checks/disclosure.py`, `tests/test_disclosure.py`, `docs/{story-notes,aciklamalar}.md`
- **AI generated:** Offline analysis of `trial-2` and comparison with the first run; the version field check no longer passes if fields are missing; 1 more test (855 total).
- **İdil changed/decided:** Ran `trial-2` and verified the evidence.

## 2026-12-16 — trust engine, structure only

- **Module/files:** `src/ghostmap/trust.py` (new), `src/ghostmap/models.py` (`Finding`), `tests/test_trust.py` (new), `docs/aciklamalar.md`
- **AI generated:** Data model and structure (cases, order of the rules, rationale), four marked placeholders that raise an error, test harness with replacement rules; 11 more tests (866 total, 1 skipped until the rules exist). **No trust rule was written by the AI.**
- **İdil changed/decided:** Trust engine before D20. The rules are still to be designed by İdil.

## 2026-12-16 — trust rules (document)

- **Module/files:** `docs/trust-rules.md` (new)
- **How the rules were made:** These rules were drafted in discussion with AI assistants (a chat assistant and Claude Code). Every rule was decided and approved by İdil, who can explain each of them. The document shows for every rule who proposed the level and who worded the rationale.
- **AI generated:** Comparison of the rules with the trial evidence and with everything the checks can report; the questions about gaps and contradictions with proposals; wording of many rationales; drafts of the remediation texts.
- **İdil changed/decided:** The levels, the two principles behind the AI's single exceptions (T-CONF-7, T-CONF-8), "different from the canary" only for claims of existence, the priority rule T-CONF-10, grouping by root cause, remediation as principle plus example, the visible authorship; read the whole document before approving it.

## 2026-12-16 — trust engine, rules applied

- **Module/files:** `src/ghostmap/{trust,models}.py`, `src/ghostmap/{trust_texts,assessment}.py` (new), `src/ghostmap/checks/cors.py`, `tests/test_trust.py`, `tests/test_assessment.py` (new), `docs/{decisions,story-notes,aciklamalar}.md`
- **AI generated:** Code that applies `docs/trust-rules.md`, with rule IDs and reasons in every finding; grouping; reading the facts from stored evidence; tests that compare code and document; the CORS check now says whether the origin `null` comes with credentials (needed to tell T-IMP-26 from T-IMP-33); 133 more tests (999 total); 30 mutation checks, two of which showed weak tests (tightened); offline run on `trial-2`.
- **İdil changed/decided:** All rules (see the entry on the document above); asked for proof that each of the 317 cases falls under a rule; approved T-CONF-11 (closing canaries not completed) and T-IMP-41 (Report-Only CSP); asked that the document and the code match completely. The comparison gave section 9 of the document, which İdil still has to review.

## 2026-12-16 — message keys and two languages (D24, D25)

- **Module/files:** `src/ghostmap/i18n/` (new), `src/ghostmap/checks/` (all modules, new `legacy.py`), `src/ghostmap/{trust,trust_texts,models,assessment}.py`, `tests/test_{i18n,trust,checks}.py`, `tests/fixtures/trial2_judgements.json`, `CLAUDE.md`, `pyproject.toml`
- **AI generated:** Plan; keys and parameters for every check result and every reason; table for older evidence; English and Turkish texts (first draft); tests for equal keys, parameters, terms and unused texts; frozen judgements of the 317 cases as a regression test. While moving the texts, the AI noticed that a finding could have claimed "filled" fields when all were empty, and gave this case its own text.
- **İdil changed/decided:** The report in two languages and why; keys and parameters in the JSON; technical terms stay untranslated; codes in the evidence, with the wish to record the weakness as its own decision. The Turkish texts are waiting for İdil's review.

## 2026-12-16 — report (D26)

- **Module/files:** `src/ghostmap/report/` (new), `src/ghostmap/i18n/` (report texts, `review.py`), `src/ghostmap/cli.py`, `tests/test_report.py` (new), `tests/test_{i18n,trust}.py`, `docs/turkce-metinler.md` (generated), `README.md`, `docs/{decisions,story-notes,aciklamalar}.md`, `pyproject.toml`, `requirements.lock`, `.gitignore`
- **AI generated:** Report model, privacy check, HTML template and style, `ghostmap report`, English and Turkish report texts (draft), review list of all texts, tests; 19 mutation checks on a copy (five missing tests found and added); report of `trial-2` in both languages, looked at in a browser on screen, on a narrow screen and as a print preview.
- **İdil changed/decided:** The plan; the visual design (colours, fonts, order, the ghost, no dark theme or badges); plain-language findings with the reasons in a section to open; two languages; the draft note on the Turkish page until the texts are approved. The Turkish texts are waiting for İdil's review.

## 2026-12-16/17 — Turkish and English texts approved

- **Module/files:** `src/ghostmap/i18n/{tr,en}.json`, `tests/test_{i18n,report}.py`, `docs/{decisions,aciklamalar,turkce-metinler}.md`
- **AI generated:** Removal of the draft notice, new status in both catalogues, adjusted tests.
- **İdil changed/decided:** Reviewed the report and the Turkish texts and approved them (2026-12-16); approved the English texts too (2026-12-17).

## 2026-12-17 — accuracy measurement: reference list (D27)

- **Module/files:** `src/ghostmap/accuracy/` (new), `tests/test_accuracy_reference.py` (new), `docs/accuracy.md` (new), `docs/accuracy/reference.{json,md}` (new), `docs/decisions.md`, `docs/story-notes.md`, `.gitignore`
- **AI generated:** Plan; first classification of all 118 challenges with reason codes and expected observations; the frozen list with its hash; checks and tests. The AI's first count of disabled challenges was wrong (15 instead of 18, a parsing bug).
- **İdil changed/decided:** Copied the files from the container; the scope rule, the reason codes and the three new ones; standard paths as a fixed list from standards with sources (B); the result types `found_in_inventory` and `found_first_step`; Geo Stalking as `not_on_list`; Outdated Allowlist as the cost of D11; checked the disabled challenges on the Score Board and found the AI's counting error; moved Login Cloud Admin; approved every line.

## 2026-12-17 — accuracy measurement: `ghostmap measure`

- **Module/files:** `src/ghostmap/accuracy/measure.py` (new), `src/ghostmap/report/accuracy_section.py` (new), `src/ghostmap/report/{__init__,render,privacy}.py`, `src/ghostmap/report/template.html.j2`, `src/ghostmap/cli.py`, `src/ghostmap/i18n/{en,tr,__init__,review}.py/json`, `tests/test_accuracy_measure.py` (new), `tests/test_i18n.py`, `docs/{accuracy,turkce-metinler,aciklamalar}.md`, `README.md`
- **AI generated:** Plan; matching of the approved expectations; reasons for a miss read from the evidence; neutral data model so that the report never imports the measuring code; the HTML section in both languages (texts marked as pending review); tests; 15 mutation checks (three missing tests found and added); development measurement of `trial-2`. The tests showed that a requested path outside the candidate list (the source map) was first called "not extracted"; fixed.
- **İdil changed/decided:** The plan; the section only through `measure` (D27); the label and the refusal of `official` for trial runs; verdict files per run.

## 2026-12-17 — verdicts, "answered" decision, limitations

- **Module/files:** `docs/accuracy/verdicts-2026-12-16-trial-2.json` (new), `docs/decisions.md`, `src/ghostmap/report/build.py`, `src/ghostmap/i18n/{en,tr}.json`, `tests/test_accuracy_measure.py`, `docs/{turkce-metinler,aciklamalar}.md`
- **AI generated:** The verdict file in the agreed format; one sentence in both languages for each reason code in the report's limitations (pending review); a test that keeps codes and sentences together.
- **İdil changed/decided:** All seven verdicts and their notes; approved the stricter "answered" definition and asked that it be recorded with its reason, because the AI had changed it before asking; asked for the limitation sentences.

## 2026-12-17 — accuracy step 3: simulated naive scanners

- **Module/files:** `src/ghostmap/accuracy/naive.py` (new), `src/ghostmap/report/{accuracy_section,__init__}.py`, `src/ghostmap/report/template.html.j2`, `src/ghostmap/accuracy/measure.py`, `src/ghostmap/cli.py`, `src/ghostmap/i18n/{en,tr}.json`, `tests/test_accuracy_naive.py` (new), `tests/test_i18n.py`, `docs/{decisions,accuracy,aciklamalar,turkce-metinler}.md`, `docs/accuracy/naive-2026-12-16-trial-2.md` (new), `README.md`
- **AI generated:** Plan; D28 text from İdil's decisions; both simulations, the classes and the candidates; details document; table in the HTML (texts pending review); tests; 11 mutation checks (one missing test found and added).
- **İdil changed/decided:** A decision on each of the 85 candidates (58 false alarms in (b), 1 in (a); the 27 CSP directive rows are duplicates of "no CSP", not false alarms); no rows for CSP or frame protection on JSON answers, because they would be results nobody observed, with a note that the numbers are deliberately conservative; two variants instead of one, with the reason that part of the context lives in the checks; the name "simulated naive scanner" and no real tool names; the two false-alarm criteria; results also in the HTML; every candidate reviewed by her.

## 2026-12-17 — fix step 1: relative links in compiled templates (D29, D30)

- **Module/files:** `src/ghostmap/extractor.py`, `src/ghostmap/collector.py`, `src/ghostmap/report/build.py`, `src/ghostmap/i18n/{en,tr}.json`, `tests/test_extractor.py`, `tests/test_collector.py`, `tests/test_accuracy_measure.py`, `docs/{decisions,aciklamalar,turkce-metinler}.md`
- **AI generated:** Plan; D29 text and its limitation sentence (pending review); `<base href>` in the collector; resolving relative links; the attribute-pair rule after the before/after comparison showed a wrong candidate (`/matTooltip`); tests; 15 mutation checks (two missing cases found and added); offline before/after comparison.
- **İdil changed/decided:** Order of the fixes; files in a directory listing are never requested (D29); `/robots.txt` in the standard list without probing its paths; the pattern name and confidence; every new probe path needs her approval.

## 2026-12-17 — RoE: `/ftp/legal.md` approved as a probe

- **Module/files:** `policy/approved_probes.json`, `docs/rules-of-engagement.md`, `docs/aciklamalar.md`
- **AI generated:** The entries in the policy file and the RoE in the existing format; the test that keeps both in agreement passes.
- **İdil changed/decided:** Approved `/ftp/legal.md` with its reason; did not approve `blankBoxes.png` (static image, as `hackingInstructor.png`); asked for a separate commit.

## 2026-12-17 — fix step 4(b): parent folder of an approved file (D30)

- **Module/files:** `src/ghostmap/extractor.py`, `src/ghostmap/cli.py`, `tests/test_extractor.py`, `tests/test_cli.py`, `docs/{decisions,aciklamalar}.md`
- **AI generated:** `parent_folder` and `with_parent_folders`; the call in the scan with the approved list; tests; 11 mutation checks (two missing cases found: the scan did not test that the approved list is used; a scan test was added).
- **İdil changed/decided:** Folder form with a trailing slash; a folder only from a file in the approved probe list, because deriving from the two images she did not approve would go around her decision.

## 2026-12-17 — shape labels and blacked-out rows (D29 addition, D31, D32)

- **Module/files:** `src/ghostmap/shapes.py` (new), `src/ghostmap/fieldnames.py` (new, the D22 name list moved unchanged from `checks/disclosure.py`), `src/ghostmap/{fingerprint,models,trust}.py`, `src/ghostmap/checks/{base,disclosure}.py`, `src/ghostmap/report/{template.html.j2,style.css}`, `src/ghostmap/i18n/{en,tr}.json`, `tests/test_shapes.py` (new), `tests/{test_disclosure,test_trust,test_i18n}.py`, `docs/{decisions,aciklamalar,turkce-metinler}.md`
- **AI generated:** Plan; the label patterns; labels in the JSON shape; one row note per sensitive field; the rows in the report (texts pending review); the weak-hashing observation with a `TODO(idil): rule` placeholder; tests incl. an end-to-end privacy test; 22 mutation checks (three missing cases found and added). Moving the name list was needed to avoid an import cycle.
- **İdil changed/decided:** Names in listings shown, not masked, with the `sensitive_looking` mark; the principle "blacked out, but visibly there"; the label list and the exception with its reason; labels only for sensitive-named fields, as a set without counts; the weak-hashing rule stays hers; a password field is `password`, `passwd` or `pwd` in the last part of the name, in any case.

## 2026-12-17 — fix step 4(a): directory listing check (D33)

- **Module/files:** `src/ghostmap/checks/disclosure.py`, `src/ghostmap/trust.py`, `src/ghostmap/report/{build.py,template.html.j2,style.css}`, `src/ghostmap/i18n/{en,tr}.json`, `tests/test_directory_listing.py` (new), `tests/{test_checks,test_i18n,test_accuracy_measure}.py`, `docs/{decisions,aciklamalar,turkce-metinler}.md`
- **AI generated:** The check (title and child links), the `sensitive_looking` mark, masking of secret parts of names, the cap of 100 names; results without a rule now carry their notes, so the names show in the report (structure only, no rule); texts pending review; tests incl. a scan that checks no listed file is requested; 19 mutation checks (one unneeded condition found and removed).
- **İdil changed/decided:** The plan; names shown, not masked, with the mark (D29 addition); the trust rule stays hers.

## 2026-12-17 — `passwd`/`pwd` as sensitive names; folder entries in `measure` (D34)

- **Module/files:** `src/ghostmap/fieldnames.py`, `src/ghostmap/accuracy/measure.py`, `tests/test_disclosure.py`, `tests/test_accuracy_measure.py`, `docs/{decisions,aciklamalar}.md`
- **AI generated:** The two list entries and their tests; `folder_key` in `measure` and its use in every path comparison there; tests.
- **İdil changed/decided:** Both decisions: the two spellings, and the trailing slash only for folder entries, only in `measure`.

## 2026-12-17 — Trust rules for directory listings and weak password hashing

- **Module/files:** `docs/trust-rules.md`, `src/ghostmap/{trust,trust_texts,models}.py`, `src/ghostmap/i18n/{en,tr}.json`, `src/ghostmap/report/template.html.j2`, `tests/{test_trust,test_report,test_directory_listing,test_i18n}.py`, `docs/turkce-metinler.md`
- **AI generated:** The rule table rows and their wording from İdil's notes; T-GRP-14 and the separate rule ID T-CONF-12 (proposals); the engine code (a derived case for weak hashing, one finding per path, `Finding.related` and anchors/links in the HTML report, the D29 note in the status reason); the Turkish texts (pending review); tests; a mutation check (15/15 caught after one added test for anchors in the low list).
- **İdil changed/decided:** Every level, status and remediation text; weak hashing as a separate finding linked to the exposure; approved the two proposals and the "one attempt gives potential" consequence.

## 2026-12-17 — Display fixes after the trial-3 report (D35)

- **Module/files:** `src/ghostmap/{trust,extractor,assessment,models}.py`, `src/ghostmap/report/{build,render}.py`, `src/ghostmap/report/{template.html.j2,style.css}`, `src/ghostmap/i18n/{en,tr}.json`, `tests/{test_trust,test_report,test_directory_listing}.py`, `docs/{decisions,story-notes,aciklamalar,turkce-metinler}.md`
- **AI generated:** Area wording for canary main paths, real paths first and a canary tag; the single "Example:" heading for general examples with a test that fails on the old template; the password-only hash sentence; `derived_from` read back from the stored extraction; tests; a mutation check (16/16 after four added tests); trial-3 report regenerated from unchanged evidence (checksums compared).
- **İdil changed/decided:** All four fixes and their wording; keeping `acquisitions.md` unmarked as a deliberate limit.

## 2026-12-17 — User data description; trial-3 verdicts

- **Module/files:** `src/ghostmap/trust.py`, `src/ghostmap/i18n/{en,tr}.json`, `tests/{test_trust,test_i18n}.py`, `docs/accuracy/{verdicts,naive-review}-2026-12-17-trial-3.json`, `docs/{story-notes,aciklamalar,turkce-metinler}.md`
- **AI generated:** The two forms of the user data description (with and without recorded shapes) and tests; a mutation check (7/7 after one added case); both decision files from İdil's decisions (90 naive decisions copied from the trial-2 categories); the Turkish wording (pending İdil's approval).
- **İdil changed/decided:** The English sentence; every verdict, including "real" for weak password hashing after reading the Juice Shop source herself (D27 unchanged).

## 2026-12-17 — D11 changed (B), redirect allowlist check, standard paths (D36), accuracy notes

- **Module/files:** `src/ghostmap/{extractor,cli,trust,trust_texts,probe_policy,models,assessment,standard_paths}.py`, `src/ghostmap/checks/{__init__,redirect}.py`, `src/ghostmap/accuracy/measure.py`, `src/ghostmap/report/{accuracy_section,build}.py`, `src/ghostmap/report/template.html.j2`, `src/ghostmap/i18n/{en,tr}.json`, `policy/approved_probes.json`, `docs/{decisions,trust-rules,rules-of-engagement,story-notes,aciklamalar,turkce-metinler}.md`, tests (`test_redirect`, `test_standard_paths`, `test_extractor`, `test_approved_probes`, `test_accuracy_measure`, `test_report`, `test_trust`, `test_checks`, `test_i18n`)
- **AI generated:** Removal of the one-variant rule; the `redirect.allowlist` check (exact Location, inconclusive on differing or failed attempts, failed targets passed from the scan); the redirect trust rule from İdil's levels; the shared-first-step note and the rule-change list in the accuracy section; the standard path list, its own approval list and RoE section 7; the robots.txt parser (inventory only); source labels for standard and robots paths; D36 with the reference quotes; the budget calculation; tests and a mutation check.
- **İdil changed/decided:** The change of D11 and its honesty sentence; the seven variants; the trust levels, labels, the remediation note and the meaning of N; the standard path list and that robots names stay visible; the shared-first-step sentence; the score board sentence in the RoE.

## 2026-12-18 — trial-4 review: measurement correction, potential marks, naive count

- **Module/files:** `src/ghostmap/accuracy/{measure,naive}.py`, `src/ghostmap/report/{accuracy_section.py,template.html.j2}`, `src/ghostmap/i18n/{en,tr}.json`, `tests/{test_accuracy_measure,test_accuracy_naive}.py`, `docs/accuracy/verdicts-2026-12-18-trial-4.json`, `docs/{decisions,story-notes,aciklamalar,turkce-metinler}.md`
- **AI generated:** The comparison of each found challenge with the frozen criteria; the correction (an answered request is `found_in_inventory`); `found_as` and `human_verdict` with their texts; potential findings counted as reported in the naive simulation; the verdict file from İdil's decisions; tests.
- **İdil changed/decided:** Asked to check "found" against the frozen definition and to correct the count without touching the reference; the "found (as potential; confirmed by a human verdict)" mark; the D28 change and its sentence; every verdict, including the human verdict on the redirect allowlist; refused linking the redirect finding to Outdated Allowlist by hand and wrote the accuracy note instead; the 12 new naive candidates are false alarms.

## 2026-12-18 — static deobfuscation deferred

- **Module/files:** `src/ghostmap/report/{build.py,accuracy_section.py,template.html.j2}`, `src/ghostmap/accuracy/measure.py`, `src/ghostmap/i18n/{en,tr}.json`, `tests/{test_report,test_accuracy_measure}.py`, `docs/{backlog,decisions,aciklamalar,turkce-metinler}.md`
- **AI generated:** The deobfuscation plan with its honest expectation (Token Sale likely unresolved); the backlog item; D37; the limitation in the report and the named note in the accuracy section; tests.
- **İdil changed/decided:** Deferred deobfuscation (an arithmetic interpreter would be a JS engine; tuning rules to one challenge breaks D27); wrote the limitation sentence; stopped new features before the official run.

## 2026-12-18 — official run: comparison, verdicts and run conditions

- **Module/files:** `src/ghostmap/accuracy/measure.py`, `src/ghostmap/report/{accuracy_section.py,template.html.j2}`, `src/ghostmap/i18n/{en,tr}.json`, `tests/test_accuracy_measure.py`, `evidence/heads/2026-12-18-official.json`, `docs/accuracy/*-2026-12-18-official.*`, `docs/{decisions,story-notes,aciklamalar,turkce-metinler}.md`
- **AI generated:** The comparison with trial-4 (from the evidence and reports, no request sent); verdict and naive review proposals carried over from trial-4; run conditions as fixed texts in the verdict file; D38; tests.
- **İdil changed/decided:** Ran the official scan offline and recorded the network facts, including the unchecked IPv6 table after the scan; asked for them to be written honestly into the report.

## 2026-12-18 — score board note corrected

- **Module/files:** `docs/rules-of-engagement.md`, `docs/decisions.md` (D38), `docs/story-notes.md`, `src/ghostmap/accuracy/measure.py`, `src/ghostmap/i18n/{en,tr}.json`, `docs/accuracy/verdicts-2026-12-18-official.json`, `docs/turkce-metinler.md`
- **AI generated:** Found in the evidence that a container restart kept the score board (continue-code hashes, `docker inspect`); the D38 correction, the story note, the run condition and the Turkish translation.
- **İdil changed/decided:** Wrote the corrected RoE sentence and named the old one her own wrong assumption; chose not to claim "recreated"; changed "score board" to "skor tablosu" in the Turkish text.

## 2026-12-18 — README, Turkish README and CONTRIBUTORS

- **Module/files:** `README.md`, `README.tr.md`, `CONTRIBUTORS.md`, `docs/assets/` (banner, pipeline and comparison cards, `make_comparison.py`)
- **AI generated:** The tested quick start commands (fresh clone: install, tests, `verify` and `report` on the official evidence); official numbers and the regenerated comparison card; corrections of three claims (the `/ftp/` listing answers a challenge, "unsalted" cannot be seen, the accuracy notes are only in measured reports); link checks; a manual check of the Blockchain Hype route in a `main.js` copy with the official run's hash.
- **İdil changed/decided:** Wrote the README drafts, the visual design and the comparison script; the D20 limitation sentence; the CONTRIBUTORS content; checked the card in Chrome.

## 2026-12-18 — pre-publication check, MIT license, gitignore

- **Module/files:** `LICENSE`, `.gitignore`, `README.md`, `README.tr.md`, `docs/backlog.md`, `docs/aciklamalar.md`
- **AI generated:** A read-only check of the whole history (identities, secrets and personal data, binary files, ignore rules) and of the working tree before publication; the MIT license text, the License sections, the gitignore change and the backlog note.
- **İdil changed/decided:** Chose MIT; decided to publish the repository as it is, keeping the old commits and the hash mapping table; asked for the gitignore and path changes.

## 2026-12-18 — network setup as run conditions

- **Module/files:** `src/ghostmap/accuracy/measure.py`, `src/ghostmap/i18n/en.json`, `src/ghostmap/i18n/tr.json`, `tests/test_accuracy_measure.py`, `docs/accuracy/verdicts-2026-12-18-official.json`, `docs/decisions.md` (D38), `docs/story-notes.md`, `docs/turkce-metinler.md`
- **AI generated:** Two fixed run condition keys (`bridged_vm`, `loopback_only`) with English and Turkish texts, a test, the D38 addition and the story note.
- **İdil changed/decided:** Decided to state the bridged VM openly as a deviation from the guide's isolation advice; gave the facts (SSH over the bridge, loopback-only binding, host browser check during setup on 2026-12-15, repeated on 2026-12-18).

## 2026-12-18 — submission: official evidence, requirements matrix, test output, sources

- **Module/files:** `evidence/official/`, `.gitattributes`, `docs/requirements-matrix.md`, `docs/evidence/test-output.txt`, `docs/GhostMap-technical-report.{en,tr}.pdf`, `README.md`, `README.tr.md`, `CONTRIBUTORS.md`
- **AI generated:** A sensitive data scan of the official evidence and reports (e-mail, JWT, tokens, cookies, IP addresses, paths, names, GhostMap's own secret detector); the byte-identical copy and a `verify` from the new place; reports rebuilt from a clean tree; the requirements matrix with example tests; the recorded test output with the tests for the four R4 cases; the Juice Shop image ID and digest from `docker image inspect`; the README sections (pinned image, environment, "Verify it yourself", "Sources and credits") and CONTRIBUTORS in the guide's module format; a check of the PDF report's findings table and numbers against the official report (no change to the PDF).
- **İdil changed/decided:** Provided the guide's requirement texts and the CONTRIBUTORS format; decided that the responses' byte sizes may be public, that `naive.json` is included, which standards are listed, the CONTRIBUTORS heading sentence, the pinned image, and to state the bridged network as a deviation; wrote the technical report (PDF, English and Turkish).
