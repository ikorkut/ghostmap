# Requirements matrix

How GhostMap meets the technical requirements of the Operation Phantom – Challenge 001 participant guide (v1.0). The
requirement column is a short English summary of the guide's Turkish text. Test names are examples, not the full list:
`pytest -q` runs 1398 tests, and [`evidence/test-output.txt`](evidence/test-output.txt) holds the recorded output.

| Req | Guide requirement (short) | Where in GhostMap | Tests (examples) | Status and notes |
|---|---|---|---|---|
| **R1** Scope control | Accept only the local target; refuse external URLs, redirects and out-of-scope links. Safe defaults and a limited request budget. | `scope.py` (allowlist, redirect check, budget, delay), `http.py` (the only place requests are sent, `follow_redirects=False`), `probe_policy.py` (denylist, approved requests), `collector.py` (same-origin scripts only), [`rules-of-engagement.md`](rules-of-engagement.md) | `test_scope.py`: `test_check_url_rejects_other_targets`, `test_check_url_rejects_parser_tricks`, `test_check_method_rejects_everything_else`, `test_guard_out_of_scope_uses_no_budget_and_no_wait`, `test_budget_allows_exactly_limit_requests`; `test_http.py`: `test_out_of_scope_url_is_not_sent`, `test_off_scope_redirect_is_recorded_not_followed`, `test_budget_exhausted_stops_sending`, `test_rate_limit_applies_between_requests`; `test_collector.py::test_cross_origin_import_is_never_requested`; `test_prober.py::test_last_check_refuses_a_request_that_is_not_approved` | **Met.** Defaults: 150 requests, 0.2 s delay, GET and HEAD only, redirects recorded and never followed, parametric routes never probed with guessed values, no login. `--official` also refuses to start with a default route. Official run: 126 of 150 requests. |
| **R2** Configuration analysis | A module that examines HTTP responses and security headers and explains each observation with its evidence. A missing header alone does not count as an exploitable vulnerability. | `checks/` (24 checks in 6 groups: headers, CSP, cookies, CORS, disclosure, redirect), `trust.py` (confidence × impact), `assessment.py`, [`trust-rules.md`](trust-rules.md), D22 | `test_checks.py`: `test_hsts_is_not_applicable_over_http`, `test_page_checks_ignore_json_and_redirects`, `test_no_cookie_is_inconclusive_and_not_a_pass`, `test_missing_referrer_policy_names_the_browser_default`, `test_wildcard_without_credentials_has_the_context_for_the_trust_engine`; `test_trust.py`: `test_impact_levels_and_reasons_are_those_of_the_document`, `test_impact_of_everything_the_checks_can_report`; `test_accuracy_naive.py::test_the_context_variant_adds_every_not_applicable_result` | **Met.** Every result carries evidence IDs and an evidence summary. See "A missing header alone" below. |
| **R3** Data and finding model | For every observation: check ID, time, evidence summary, confidence level, risk rationale and remediation. Do not store sensitive data. | `models.py` (`PathAssessment`, `Finding`: `check_id`, `timestamp`, `evidence_summary`, `evidence_id`, `observation_confidence`, `impact`, `status`, `rationale`, `remediation`, `source`), `redaction.py`, `evidence.py`, `shapes.py` | `test_trust.py`: `test_remediation_texts_are_those_of_the_document`, `test_a_finding_never_claims_filled_fields_that_were_not_seen`; `test_redaction.py`: `test_mask_jwt_email_and_tokens`, `test_cookie_value_is_masked_and_attributes_stay`, `test_secret_headers_are_masked_completely`; `test_report.py`: `test_no_body_value_or_environment_in_the_report`, `test_a_secret_in_the_evidence_gives_no_file_at_all`; `test_evidence.py::test_tampering_is_found` | **Met.** Confidence (high/medium/low/inconclusive) and impact (high/medium/low/none) are kept apart. No response body, field value or value length is stored; the only exception is a shape label for sensitive fields (D32). Responses' own byte sizes are kept. The JSON report holds message keys; the readable rationale is in the HTML report (D24). |
| **R4** Tests and validation | Positive and negative tests with synthetic HTTP responses; tests for faulty responses, timeouts, repeated findings and out-of-scope addresses. | `tests/` (27 files, `respx` mocks, synthetic JS and HTTP fixtures, no network) | The four required cases, test by test: [`evidence/test-output.txt`](evidence/test-output.txt) | **Met.** 1398 tests pass. |
| **R5** Reporting | JSON and a readable HTML or PDF output. Show passed, failed and not assessable checks separately. | `report/` (`build.py`, `render.py`, `template.html.j2`), `cli.py report` | `test_report.py`: `test_json_structure`, `test_headline_and_sections_in_both_languages`, `test_uncertain_problems_are_listed_separately`, `test_html_is_one_offline_file`, `test_evidence_is_not_changed_and_an_older_report_is_replaced` | **Met.** `report.json`, `report.en.html` and `report.tr.html` (one offline file each), rebuilt from sealed evidence. Separate sections: findings, potential findings, avoided false alarms, passed, inconclusive, not applicable. The technical report is a separate PDF in English and Turkish ([`GhostMap-technical-report.en.pdf`](GhostMap-technical-report.en.pdf), [`GhostMap-technical-report.tr.pdf`](GhostMap-technical-report.tr.pdf)). Official reports: [`../evidence/official/reports/`](../evidence/official/reports/). |
| **R6** Originality | Develop your own analysis logic instead of handing in a ready-made scanner as it is. Libraries and AI help are allowed; sources and use must be disclosed. | Own logic: route extraction from JavaScript (`jsscan.py`, `extractor.py`), canary baselines against soft 404s (`fingerprint.py`, `prober.py`), the trust engine with İdil's rules (`trust.py`, [`trust-rules.md`](trust-rules.md)), hash-chained evidence (`evidence.py`), accuracy against a frozen reference list (`accuracy/`). No scanner is wrapped. | `test_extractor.py::test_string_without_context_is_unclassified_and_never_probed`, `test_trust.py::test_existence_is_never_confirmed_without_a_difference_from_the_canary`, `test_trust.py::test_approved_path_with_the_default_response_is_a_false_alarm`, `test_evidence.py::test_records_are_chained` | **Met.** Libraries: httpx, pydantic, Typer, Jinja2 (runtime); pytest, respx (tests); listed with licenses in the README's "Sources and credits". AI use: [`AI_USAGE.md`](../AI_USAGE.md), one entry per task; every trust rule says who decided it. |

## A missing header alone (R2)

The guide says that a missing header alone is not an exploitable vulnerability. GhostMap handles this in three places:

1. **Context in the checks (D22).** A header is judged only where it can work. HSTS is `not_applicable` over plain HTTP,
   because browsers ignore it there (`test_hsts_is_not_applicable_over_http`). CSP, frame protection, `Referrer-Policy` and
   `Permissions-Policy` are judged only on HTML pages, not on JSON answers or redirects
   (`test_page_checks_ignore_json_and_redirects`). No cookie seen is `inconclusive`, not `pass`.
2. **Impact in the trust rules.** A missing header on its own gets a low impact with a reason, for example T-IMP-9
   ("the default of current browsers is safe" for `Referrer-Policy`) and T-IMP-13 (`nosniff` "only matters together with
   content that a browser could misread"). A weak header counts for more only together with a real exposure, and then
   the combination is named in that finding's rationale (T-IMP-12: CORS `*` and no `no-store` on an endpoint that returns
   sensitive data without a session). The same missing header on many pages is one finding (for example T-GRP-8).
3. **The naive comparison (D28) shows the difference.** From the same stored responses, a simulated scanner that reports
   every missing header everywhere ("naive-context") reports **219** items in the official run; GhostMap reports **13**
   (11 findings, 2 potential). Of the naive items, 111 are repeats of the same problem on other paths, and **72** are false
   alarms confirmed by İdil: 48 × HSTS over HTTP, 23 × the cache rule on answers without sensitive data, and 1 "file
   exists" that was the home page answering an unknown path. Details:
   [`accuracy/naive-2026-12-18-official.md`](accuracy/naive-2026-12-18-official.md).

## Partly met or not met

- **Cookie checks** were `inconclusive` in the official run: the target set no cookie on GET or HEAD without a login,
  and logging in is forbidden by the rules of engagement.
- **CORS origin reflection** is not tested, because GhostMap sends no `Origin` header (D22); reported as a limitation.
- **Risky patterns inside the JavaScript itself** (for example tokens in `localStorage`) are not looked for (D20, backlog).
- **Routes built at runtime with arithmetic** are not resolved, because GhostMap never runs the target's code (D37).
- **Isolation:** the guide advises against a bridged network. The VM was bridged for SSH; the target was bound to
  `127.0.0.1` and the official run had no default route. This deviation is written in the README and in the report's
  run conditions (D38).
