# Design Decisions

Decisions made by İdil after the JavaScript research (`research/js-analysis.md`, 2026-12-15).
Each decision lists what was decided, why, and what follows from it.

---

## D1. Collector follows module imports

**Decision**
The collector collects the `<script src>` files of the index page and also follows chunks loaded
by static `import` and dynamic `import()`. It only follows same-origin `.js` files, at most
depth 2, at most 25 files. Within the run budget of 150 requests, the collector may use at most 25.

- Depth: `<script src>` files of the index page are depth 0, the files they import are depth 1,
  and the files those import are depth 2. Nothing deeper is fetched.
- The index page request counts toward the collector's 25 requests, so at most 24 JavaScript
  files are fetched.
- `<link rel="modulepreload" href>` tags of the index page are depth-0 sources, like `<script src>`.
- Same origin is strict: only the exact origin (scheme, host, port) of the base URL is accepted.
  `localhost:3000` and `127.0.0.1:3000` are different origins, consistent with the narrow
  allowlist in `scope.py`.
- Accepted file extensions: `.js` and `.mjs`.
- Soft-404 protection: a 200 response whose `Content-Type` is not JavaScript
  (`application/javascript`, `text/javascript`, `application/x-javascript`, `text/ecmascript`
  or `application/ecmascript`; a `charset` parameter is allowed) is not treated as a
  JavaScript file; it is recorded as skipped with reason `unexpected_content_type`.
- The file content is kept in memory only for the extractor. It is excluded from serialisation:
  persistent records (JSON report, evidence) contain only the file's `sha256` and `size`.

**Rationale**
In the local Juice Shop, `main.js` loads 4 chunks with static imports and 8 with `import()`.
None of them appear as `<script src>`, so a collector that only reads `<script src>` misses part
of the attack surface. Hard limits on depth, file count and requests keep this extra discovery
bounded and predictable.
The index page already lists the static chunks as `modulepreload`, and the browser fetches them
immediately, so they belong at depth 0. Single-page applications may answer a missing file with
`index.html` and status 200; without the content-type check that HTML would be passed to the
extractor as JavaScript. Excluding file content from persistent records keeps reports and evidence
small and avoids copying third-party code into them, while the hash still proves which file was analysed.

**Consequences**
- The collector parses JavaScript for import references, not only HTML for `<script>` tags.
- The accepted list covers the current standard type (`text/javascript`) and the common legacy
  JavaScript/ECMAScript types. A server that uses any other type (for example
  `application/octet-stream` or `text/plain`) would have its files skipped; they appear in the
  skipped list with reason `unexpected_content_type`, so the cause is visible in the report.
- Every followed URL goes through the scope guard; cross-origin or non-`.js` references are recorded but not fetched.
- Files beyond the depth or file limit are recorded as "not collected (limit)" so the report shows what was skipped.
- Coverage depends on the limits. If a future build has more chunks, some will be skipped, and the report shows this.

---

## D2. Classification by context

**Decision**
Every extracted candidate gets exactly one category: `server_api`, `server_page`, `client_route`,
`external_url`, `unclassified` (added by D18) or `noise`. Two properties are independent of the category:
`parametric` (bool) and `extraction_confidence` (`high` / `medium` / `low`).
Classification uses the **context** in which the string appears, not the shape of the path:
an argument of `http.<method>(`, a `path:` key in the route array, `navigate` / `routerLink`,
or `window.location` / `href` / uploader `url`.

**Rationale**
The research showed that the same shape means different things: `/search` is a client route
in `navigate([`/search`])`, while `/engine.io` under a `path:` key is a library option.
Only the surrounding code tells them apart. Keeping `parametric` and `extraction_confidence`
separate from the category lets the report and the trust engine reason about each one independently.

**Consequences**
- The extractor stores the context (pattern name, source file, offset) with each candidate, for evidence.
- Only `server_api` and `server_page` candidates can ever be probed; `client_route`, `external_url`, `unclassified` and `noise` are inventory only.
- Strings found without a known context get `low` confidence, or are classified as `noise`.

---

## D3. Pattern A resolved per class, in a separate step

**Decision**
`this.host` is resolved per class (pattern A: `host=this.hostServer+`/api/X`` followed by
`this.host+`/suffix``). Paths resolved this way get `extraction_confidence=medium`.
Suffixes that cannot be resolved are recorded as `unresolved` and are never probed.
Implementation order: first patterns B/C/D and the route array, then pattern A as a separate step.

**Rationale**
Resolving pattern A depends on a guess about where a class ends in minified code. Marking these
results `medium` makes that uncertainty visible. Implementing the deterministic patterns first
gives a working, tested extractor before the heuristic part is added.

**Consequences**
- Pattern A can be changed or switched off without touching the deterministic patterns.
- `unresolved` suffixes appear in the inventory, so the report is honest about what could not be mapped.
- The pattern A heuristic needs its own synthetic test fixtures, including class boundaries that are hard to find.

---

## D4. Parametric path normalisation; only fully constant paths are probed

**Decision**
`${...}` and `+identifier` parts are normalised to numbered placeholders `{param1}`, `{param2}`, ….
The query string is kept separate from the path. Two kinds of query values are treated differently:

- **Dynamic values** (filled in at runtime, `${...}` or `+identifier`): only the parameter
  **name** is recorded, never a value, and the path is parametric.
- **Constant values** (literal text written in the public JavaScript, e.g. `?key=nftMintChallenge`):
  the value is stored and the path is probed exactly as written in the code, query included.
- **Exception:** a constant value that looks like a secret (token, API key, JWT-like string) is
  masked in the inventory and evidence, and that path is not probed.

Rule: only fully constant paths are probed, and a fully constant path is probed as written.

**Rationale**
This follows CLAUDE.md rule 5 (parametric routes are never probed with guessed values).
Numbered placeholders make paths comparable and deduplicable.
A request without the constant query is a different request, so dropping the query would stop us
from observing the call the application really makes. The rule "never store values" exists for
dynamic values that arrive at runtime, which may be personal or session data. Constant text that is
already published in public JavaScript is outside that rule. A constant that looks like a secret is
still masked (CLAUDE.md rule 6) and not probed, because sending it would mean using a credential.

**Consequences**
- `/rest/basket/${t}/coupon/${i}` becomes `/rest/basket/{param1}/coupon/{param2}`, `parametric=true`, not probed.
- `/rest/user/security-question?email=`+t becomes path `/rest/user/security-question`,
  query parameter names `["email"]`, `parametric=true`, not probed.
- `/api/Challenges/?key=nftMintChallenge` is recorded with path `/api/Challenges/`, query
  `key=nftMintChallenge`, `parametric=false`, and probed as `/api/Challenges/?key=nftMintChallenge`.
- The extractor needs a secret-looking detector for constant query values (shared with the
  redaction rules in `evidence.py`); a masked value marks the candidate as not probeable.
- Fewer endpoints are probed, but every probe is free of guesses.

---

## D5. Non-GET/HEAD endpoints are inventory only

**Decision**
Paths that the code calls with POST, PUT, PATCH or DELETE are recorded in the inventory together
with their method, but are not probed. The report lists them separately as
"inventory only - method outside GhostMap policy".

**Rationale**
GhostMap may only send GET and HEAD (CLAUDE.md rule 2). Sending GET to an endpoint built for POST
gives no meaningful observation of that endpoint. Listing these endpoints still documents the full
attack surface without breaking the policy.

**Consequences**
- The extractor records the HTTP method found at each call site.
- A path called with several methods (for example GET and PUT) can still be probed with GET; only the non-GET uses are inventory only.
- The report has a separate section for these endpoints.

---

## D6. One request for `main.js.map`

**Decision**
One GET request is sent to `main.js.map`. A publicly available source map is a candidate for an
information disclosure finding.

**Rationale**
The research found no `sourceMappingURL` comment and no `SourceMap` header, but the map file could
still be served. One request is a small cost for checking an issue that reveals the original source code.

**Consequences**
- The request comes from the source map budget (1), not from the collector's budget.
- The response is compared against the soft-404 fingerprints (D7) before it is treated as "source map exists".
- Only this one file is checked; maps for other chunks are not requested.

---

## D7. Soft-404 detection with canary requests

**Decision**
At the start of a scan, 6 canary requests are sent, two with different random names in each area:
`/ghostmap-canary-<random>`, `/rest/ghostmap-canary-<random>`, `/api/ghostmap-canary-<random>`.
(Updated 2026-12-16: 6 instead of 3. Two answers per area make it possible to see which parts change.)
Every response gets a fingerprint and is compared with all canaries and with the index page:

| Result | Definition |
|---|---|
| `exact` | same status code, content type and raw body hash |
| `normalized` | same status code, content type and normalised body hash |
| `similar` | same status code and content type; same title (HTML) or field names (JSON); size difference at most 5% |
| `different` | everything else |

Only `exact` and `normalized` count as a match. A matching response is marked
"indistinguishable from server default response", not "endpoint exists". `similar` is recorded as a hint.
Normalising replaces only the requested path (which contains the canary name), ISO timestamps and UUIDs.

At the end of the run, one closing canary per area is sent and compared with the opening canaries of the
same area. If one does not match, the run is marked "baseline drift detected – results may be unreliable".

**Rationale**
Single-page applications often return the index page with status 200 for unknown paths. Without
a baseline, every probe would look like a found endpoint. The three canaries cover the three
areas that may behave differently (static/SPA fallback, `/rest`, `/api`). This comparison is the
basis for the trust engine's separation of real findings from false alarms.
Normalising all numbers would hide real differences, so only known changing parts are replaced.
If the server's default response changes during the scan, all soft-404 comparisons become invalid: the
tool must also check its own measuring conditions.

**Consequences**
- Canaries run before any probing; a scan cannot probe without fingerprints.
- The random part is generated per run and recorded in the run metadata, so the evidence is reproducible.
- An area whose opening canaries both fail is not probed (`no_baseline`).
- If a closing canary fails or cannot be sent, the run says that the baseline could not be re-checked; it
  is not called stable.
- The open question about changing content is resolved by the `normalized` level.
- **Reviewed after the first live run (2026-12-16), 5% stays:** On this target no 'similar' outcome occurred;
  recomputing with thresholds from 0% to 100% did not change any result. The threshold is therefore not validated
  on this target.
- For `different`, no reference is recorded: naming a canary would suggest a closeness that does not exist.
- The trust engine's rules for using these fingerprints are İdil's to define (see CLAUDE.md, trust engine rule).

---

## D8. Budget allocation

**Decision**
Upper limits within the run budget of 150 requests (updated 2026-12-18, for 47 approved requests: 43 from the code
and 4 standard paths):

| Item | Requests at most |
|---|---|
| Collector (index page included) | 25 |
| Opening canaries | 6 |
| Source map | 1 |
| Pass 1 and pass 2 (47 approved requests) | 94 |
| Closing canaries | 3 |
| **Total for both passes** | **129 / 150** |
| Third attempts: what is left | at most 21 of 47 |

**Rationale**
Fixed shares for discovery stop one phase from using up the whole budget and leaving nothing for
validation. Both passes always fit. Since 2026-12-18 not every request can also get a third attempt: third attempts
come after both passes, and if more than 21 were needed, the run would stop as incomplete. trial-3 needed about one.
Until 2026-12-17 (34 requests) the total with every third attempt was 137 / 150.

**Consequences**
- Each phase needs its own limit, checked in addition to the global budget in `scope.py`.
  The global `RequestBudget` remains the final hard limit.
- 3 requests are always kept back for the closing canaries, also when the budget runs out during probing.
- If the collector uses fewer than 25, the rest goes back to probing.
- Re-verification requests count against the same budget (see the `http.py` no-retry decision).

---

## D9. Extractor structure and implementation order

**Decision**
The extractor is built in two steps. Step 1: patterns B/C/D, the route array, `navigate` /
`routerLink`, server pages (`location`, `href`, uploader `url`, translation prefix/suffix) and the
noise rules. Step 2, directly after: pattern A (`this.host` per class) and local variables.
Two helper modules are added: `jsscan.py` (reads JavaScript expressions: strings, template literals,
brackets, comments, regex literals) and `redaction.py` (secret detection and masking).
`Candidate` and its parts live in `models.py`.

**Rationale**
Regex alone cannot read expressions such as `` `${L$.hostServer}/rest/2fa/verify` `` reliably; the
research missed exactly these. A small, separately tested reader finds where an expression ends.
Secret detection is needed both here (D4) and later in `evidence.py`, so it gets its own module.
`Candidate` crosses module boundaries (extractor, prober, trust, report), so it belongs in `models.py`.

**Consequences**
- After step 1, about two thirds of the HTTP calls in Juice Shop (those that start with `this.host`)
  are recorded as `unresolved` until step 2 is done. This is accepted.
- CLAUDE.md's architecture section lists `jsscan.py` and `redaction.py`.
- An expression that `jsscan` cannot read is counted, not guessed; the count is part of the result.

---

## D10. Secret rule for constant values

**Decision**
A constant value (for example a constant query value, D4) is treated as a secret and masked if:
- it contains a JWT-like string, or
- it is 32 or more hexadecimal characters, or
- it is 24 or more characters long and contains both letters and digits, or
- its parameter name is one of `token`, `access_token`, `secret`, `password`, `apikey`, `api_key`,
  `auth`, `session`, `sig`.

Exception: a value that starts with `http://` or `https://` is a URL and is not treated as a secret
as a whole.

**Rationale**
The decision is based on the value, not on vague names: `key=nftMintChallenge` is a public challenge
name, not a key, and must stay probeable as D4 requires. The listed names are clear enough to be
masked whatever their value. URLs often contain long letter-digit parts (for example a public
cryptocurrency address in `/redirect?to=…`) that are not secrets.

**Consequences**
- `?key=nftMintChallenge` stays constant and probeable; a JWT or a long token in a query is masked
  and its path is not probed.
- Snippets in evidence are masked with the same rule. In line with CLAUDE.md rule 6, e-mail-like
  values are also masked, in snippets and in query values.
- Within an `http(s)://` URL in a snippet, long letter-digit parts are not masked, but JWTs, e-mail
  addresses and values of the listed secret parameter names still are.

---

## D11. `/redirect?to=` is probed once, never with our own value

**Decision**
Of the `/redirect?to=…` variants found in the code, only the first one in code order is eligible for
probing; the others stay in the inventory. **Strict rule: the `to` parameter is never given a value
that is not written in the code.** Putting our own value there would be an active open-redirect test,
which is out of scope for GhostMap.

**Rationale**
All variants hit the same server endpoint; one observation shows how it behaves. Each extra variant
costs budget without new information. Choosing the target of a redirect ourselves turns observation
into exploitation testing.

**Consequences**
- The extractor marks the other variants with the block reason `redirect_variant_inventory_only`.
- GhostMap never builds query values; it only uses values copied from the code (D4).
- The redirect response is recorded and never followed (`http.py`, CLAUDE.md rule 3).

**Changed 2026-12-17 (B), decided by İdil**
Every `/redirect?to=` variant whose `to` value is written in the code may be probed; the block reason
`redirect_variant_inventory_only` is no longer given (older evidence still shows it). Reason: checking every redirect
destination of the application's own code is an allowlist check that is done in real assessments too; no value is
invented, only the values of the code are used, and redirects are never followed. The strict rule above stays.

This rule was changed after the development measurement showed Outdated Allowlist as missed (own_policy); the
reference list was not changed. The report says this in its accuracy section.

The answers are judged by the check `redirect.allowlist` and the trust rules T-IMP-45, T-GRP-15 and T-REM-17. If the two
attempts differ or one failed, the result is `inconclusive`.

---

## D12. Other extraction outputs

**Decision**
- Low-confidence `server_*` candidates may be probed. The prober will probe in the order
  high → medium → low confidence; the extractor only has to record the confidence.
- Client route parameter names from Angular are kept: `address/edit/:addressId` becomes
  `/address/edit/{addressId}`.
- A translation loader `prefix` + `suffix` (`/assets/i18n/` + `.json`) produces the parametric,
  non-probed candidate `/assets/i18n/{param1}.json`. No file name that is not in the code is invented.
- Routes defined with `matcher:` appear in the report as a separate record:
  "detected but path not extractable".

**Rationale**
Probing order makes the most reliable candidates use the budget first. Angular parameter names carry
meaning and client routes are never probed anyway. Guessing a language file (for example `en.json`)
would be probing with a guessed value (CLAUDE.md rule 5). A matcher route exists but its path is built
at runtime; hiding it would make the inventory look more complete than it is.

**Consequences**
- `Candidate` carries `extraction_confidence`; ordering is implemented in `prober.py`.
- The extraction result has a list of unextractable routes next to the candidates.

---

## D13. Service bases are server API addresses, not noise

**Context**
In the manual spot check İdil found that `/api/Products` (candidate #12) was classified as noise by the
`concat_fragment` rule. The code is ``host=this.hostServer+`/api/Products` ``: the base address of an
Angular service class (pattern A, D3). 24 of the 27 `concat_fragment` entries were service bases. The
other 3 were suffixes held in local variables, which step 2 of D9 resolves.

**Decision**
- The address in ``host=X.hostServer+`…` `` is a `server_api` candidate marked as `service_base`.
- If no `http` call uses exactly this address, it is not probed (`service_base_not_called`).
- If its class cannot be resolved, it stays in the report as `unresolved`, with the reason.

**Rationale**
Counting real API addresses as noise makes the noise number in the report misleading. If resolving
pattern A fails, the base address would also disappear from the server inventory. A base that is never
called directly is only known as a prefix, so requesting it would go beyond what the code shows.

**Consequences**
- `Candidate` has `service_base` and `unresolved_reasons`. A base and a direct call to the same address
  are merged into one candidate, which then follows the normal probe rules.
- A path with and without a trailing slash (`/api/Products`, `/api/Products/`) is kept as two
  candidates, because only the second one is called in the code.
- `concat_fragment` still applies to other string fragments that follow a `+`.

---

## D14. Probe denylist and review rule for GET requests

**Context**
After pattern A was resolved, `GET /rest/web3/nftMintListen` became probe-eligible. Its name suggests
that the request starts something on the server.

**Decision**
1. **Denylist** (`PROBE_DENYLIST`), maintained by hand. Entries:
   `GET /rest/web3/nftMintListen`, `GET /rest/saveLoginIp`, `GET /rest/repeat-notification`. A denylisted path is never probed, and an approval does not override it.
2. **Review rule:** a GET candidate whose name contains an action word (listen, start, stop, reset,
   delete, remove, apply, submit, mint, erase, logout, checkout, save, repeat, erasure, register) gets the block reason `needs_review`.
   It can be probed only after İdil approves that exact request in `REVIEW_APPROVALS`.

**Rationale**
GET is expected to have no side effects, but not every application follows this. `nftMintListen` may
also make the server connect to an external network, which conflicts with the isolated-environment rule.

**Consequences**
- Both tables are in `src/ghostmap/probe_policy.py`, each entry with a reason, so changes are visible in git.
- The denylist ignores case, a trailing slash and the query. An approval covers only the exact path and query.
- Words are matched anywhere in the path or query, without regard to case. Too many matches only cost a
  manual review. This also blocks `/api/Challenges/?key=nftMintChallenge`, which D4 would allow, until it
  is reviewed. It has been approved since.
- A name can hide a side effect without containing any of these words, so İdil also approves the full
  list of probe-eligible candidates before `prober.py` is written (rules of engagement). The approved
  list is in [rules-of-engagement.md](rules-of-engagement.md).

---

## D15. Runtime params of the code's request are recorded, not invented

**Context**
Some GET calls pass an options object after the URL: `http.get(url,{params:e})`. Angular adds these values
to the query at runtime, so the URL in the code is not the complete request.

**Decision**
- The extractor records `has_runtime_params` on the source and on the candidate.
- The request is probed without these params. No value is invented (CLAUDE.md rule 5).
- The report automatically shows the note "probe differs from the code's request: runtime params omitted".

**Rationale**
The response without params can differ from what the real client gets. The reader of the report must know
that before interpreting the result.

**Consequences**
- The note is a computed field (`probe_notes`) on `Candidate`, so it is part of the JSON output and the
  report only has to display it. It is omitted if the code also calls the same URL without params.
- Only GET, HEAD and DELETE calls are checked: for the other methods the second argument is the body.
- Options passed as a variable (`http.get(url, options)`) are not detected.

---

## D16. The approved probe list is enforced in code

**Context**
"What is not on the list is not probed" was only written in the rules of engagement. A new candidate
from a changed `main.js` could have counted as probe-eligible.

**Decision**
- The approved requests, their reasons and the manifest of the JavaScript files (URL and SHA-256 of every
  collected file, sorted by URL) are stored in `policy/approved_probes.json`. (Updated 2026-12-16: at first
  only `main.js` was covered.) A test checks that this file and `rules-of-engagement.md` agree.
- The prober sends only requests on this list and records the others as `not_approved`.
- If any JavaScript file is changed, added or removed, the prober sends nothing, not even canaries, and
  returns "re-approval required" with the list of differences.

**Rationale**
Defense in depth: the extraction rules decide what could be probed, the approval decides what may be
probed. A mistake in one layer is stopped by the other. Binding the approval to all files means that a
changed application is reviewed again, also when the change is in a lazily loaded file.

**Consequences**
- The list narrows the rules and never widens them: a request must be probe-eligible *and* approved.
- A missing or invalid file is an error. The file may not contain a host, a placeholder, a duplicate or
  a denylisted path.
- Approval is for the exact path and query.
- Loading and checking are in `probe_policy.py`; `prober.py` checks before its first request, and checks the
  list again directly before each probe.
- On 2026-12-16 the collector and the extractor were run alone; İdil reviewed the new candidates and
  approved the manifest of 18 files. The probe list stays at 34 requests.

---

## D17. Prober behaviour

**Decision**
- **Order:** manifest check, opening canaries, source map, pass 1, pass 2, third attempts, closing canaries.
  Within a pass: high, medium, low extraction confidence, then by name.
- **Repetition:** every approved request is sent in two separate passes. A third attempt follows only if
  the two results do not match (D7) or one failed.
- **Method:** always GET. HEAD is used only as the next attempt after a body over the 10 MB limit.
- **Stopping:** probing stops on a 429 response, after 3 timeouts or connection errors in a row, or when
  the budget is used up. Existing results are kept and the run is marked `incomplete`. After a 429 or an
  unavailable target, no closing canaries are sent either.
- **Stored:** time, method, outcome, status code, masked headers, size, raw and normalised SHA-256, masked
  title, duration, redirect, and for JSON the record count and, per field, the name, the types and whether it
  is empty (updated 2026-12-16).
- **Not stored:** body, JSON values and their length, cookie values, tokens, e-mail addresses. The body stays in memory for
  `checks/` and is excluded from the output.
- `fingerprint.py` is a separate module.

**Rationale**
Two passes separated in time show whether a result is repeatable. Finishing pass 1 first means that every
request is seen at least once if the budget runs out. The fingerprint needs the body, so HEAD is not
enough; servers often run the same code for HEAD, so it is not safer either.

**Consequences**
- `empty` is true if every occurrence of the field is `null`, `""`, `[]` or `{}`. `0` and `false` are values. This
  answers "is a sensitive field filled?" without storing the value.
- The length of a value is never stored either: it can give something away, for example the algorithm of a
  password hash. The size of the whole body is still stored, because the comparison of D7 needs it.
- `stability`: `stable`; `content_varies` (same status code and content type, different content);
  `unstable` (different status code or content type); `single` (one response); `none` (no GET response).
- `matches_default_response` is empty if the attempts disagree.
- The prober records facts only. Rules for judging them belong to the trust engine and are İdil's.
- JSON field names are normally not personal data, but an API may use data as keys. Names that look like
  e-mail addresses or tokens are masked; other cases cannot be recognised.

---

## D18. `fetch` calls, strings without context, and keys inside text

**Context**
The pre-run over all 18 JavaScript files showed three gaps: `fetch(...)` calls were not recognised, strings
such as `/WO!_$dX$` counted as client routes only because they start with `/`, and error texts such as
`` `Invalid path: `+s `` were read as `path:` keys.

**Decision**
- `fetch(url, options)` is a context like `http.get(`. Without a `method` option it is GET, otherwise the
  given method. If the options are not readable (a variable, a spread, a computed method), the method is
  recorded as unknown.
- A string found only by the sweep, without a route context, is `unclassified`, not `client_route`. The
  report shows this group separately. If the same path is a known client route, the string is one more
  source of that route.
- `path:`, `url:`, `prefix:` and `matcher:` count as object keys only directly after `{` or `,`.

**Rationale**
D2 says that the context decides, not the shape; the sweep broke that rule for client routes. Counting such
strings as routes makes the attack surface look larger than it is.

**Consequences**
- The note of D15 appears only if every GET call of a candidate uses runtime params. `/api/Challenges/` is
  also called with `fetch` without params, so it no longer has the note.
- `unclassified` is never probed.
- `this.fetch(` and definitions of a method called `fetch` are ignored: they belong to libraries.
- Sweep results that look like server addresses (`/rest/…`, `/api/…`) or files keep their category.
- The approved probe list is unchanged (checked automatically: the same 34 requests).

---

## D19. Evidence chain and command line

**Decision**
- **Chain:** every run has a folder `evidence/raw/<date>-<name>/` with `evidence.jsonl`, one record per
  line. A record has `index`, `evidence_id`, `timestamp`, `type`, `payload`, `late_redaction`, `prev_hash`
  and `hash`. The hash is the SHA-256 of the canonical JSON of all other fields. The first `prev_hash` is 64 zeros.
- **Canonical JSON:** sorted keys, no spaces, UTF-8, no floats and no NaN.
- **Order:** `run_start`, `artifact`, `manifest_check`, `attempt` (one per request), `observation`,
  `baseline_check`, `run_end`. `run_end` is the seal. Records are written directly after each event.
- **Other files:** `collection.json`, `extraction.json` and `approved_probes.json`, covered by their SHA-256 in the chain.
- **Never stored:** response bodies, file contents, the index page, source map content, JSON values, cookie
  values, tokens, e-mail addresses, user name, host name, absolute paths, environment variables. Short masked
  code snippets around each candidate are stored in `extraction.json` (D9, D10).
- **Late redaction:** every string is checked again for JWTs and e-mail addresses before it is written. A hit
  is masked and the record is marked `late_redaction: true`. `scan` and `verify` then warn: "N records
  required late redaction – an earlier masking layer missed something".
- **`verify`** checks the form, numbering, hashes, seal, other files, unexpected files and the references from
  observations to attempts. The result is `valid`, `invalid` or `incomplete` (no seal).
- **Head hash:** for a trial, İdil notes it. For an official run it is also written to
  `evidence/heads/<run>.json`, which is committed, and shared outside the repository.
- **Official run:** `--official` refuses to start if the git tree is not clean, if there is a route to the
  internet, or if one of them cannot be checked. Only local files are read for this.
- There is no option for the target, the budget or the approval. Collector and prober share one budget.
- New pinned dependency: `typer`.

**Rationale**
A chain makes every change visible, but somebody who can write to the folder can calculate a new chain. Only
a head hash kept elsewhere protects against that, so `verify` says so when none is given. Masking and marking
is better than stopping: a stopped run loses more evidence, and the mark shows that a layer has a gap.

**Consequences**
- An existing run folder is never overwritten. Folders and files are readable only by the user.
- Ctrl+C seals the run as `aborted`; a crash leaves a run without a seal, which `verify` calls `incomplete`.
- Long tokens are not searched in the late check, because SHA-256 values look the same.
- The time comes from the system clock and is not proven by the chain.

---

## D20. Passive JS security observations

**Decision**
After the prober and the basic header checks, `checks/js_observations.py` will look for security-relevant
patterns in the JavaScript files that were already collected. It sends no additional request. The first
version has 4 rules:
- **(a)** an auth token is stored in `localStorage` or `sessionStorage`,
- **(b)** calls of Angular's `bypassSecurityTrust*`,
- **(c)** routes protected only on the client side with `canActivate`,
- **(d)** constant secrets embedded in the JavaScript, checked against known default keys of public libraries.

**Rationale**
The idea comes from the manual spot check, candidate #4: the code next to the upload URL reads a token from
`localStorage`. The files are already there, so the observations cost no budget and no load on the target.

**Consequences**
- An observation is a risk signal, not proof of a vulnerability. It is reported as "observation confidence:
  high (seen in code), impact: contextual, status: potential – needs verification".
- For rule (d), matches with known public library default keys are reported as low-impact observations, not as
  leaked secrets. Values are never stored. The preliminary count is in [backlog.md](backlog.md).
- The trust rules that use these observations are İdil's to define.

---

## D21. Reproducible installs

**Decision**
`requirements.lock` pins the exact version of every package in the development environment, including
indirect dependencies and test tools. The README describes the installation from this file.

**Rationale**
Reproducible installs: `pyproject.toml` pins only the direct dependencies. Without the lock file, a later
installation could get other versions of indirect packages, and results or tests could differ.

**Consequences**
- After a dependency change, `pyproject.toml` and `requirements.lock` are updated together.
- The file was created with Python 3.14; other Python versions may need other packages.
- It pins versions, not file hashes, and not the build tool (`setuptools`) used to install GhostMap itself.

---

## D22. Security checks report observations only

**Decision**
- Checks send no request. They read responses that the collector and the prober already received.
- A check gives one of four outcomes: `pass` (protection present), `issue` (missing or weak), `not_applicable`,
  `inconclusive` (not enough data). Severity and final status are decided in `trust.py`.
- The same observation on several paths is one result with a list of paths and evidence IDs.
- Order: `headers`, `csp`, `cookies`, `cors`; then `disclosure` with the cache rule; D20 last.
- **False alarm rules:** HSTS is `not_applicable`, because browsers ignore it over HTTP. CSP, frame protection,
  `Referrer-Policy` and `Permissions-Policy` are judged only on HTML pages. No cookie seen is `inconclusive`, not
  `pass`. `unsafe-inline` does not count if the policy has a nonce or a hash. A path that matches the server's
  default response (D7) gives no result of its own.
- **CORS:** GhostMap sends no `Origin` header, so reflection of the origin is not tested. This is reported as a
  limitation. For `*` without credentials the result carries the context "Access-Control-Allow-Origin: * without
  credentials – browsers do not send cookies to such endpoints cross-origin".
- **Sensitive JSON fields** (one list in one place): password, password hash, hash, salt, secret, totp secret, token,
  deluxe token, jwt, session, api key, private key, mnemonic, seed, card num, cvv, email, login ip, security answer.
  The last part of the field name (`User.password` → `password`) is split into words at camelCase and snake_case
  (`geoStalkingMetaSecurityAnswer` → geo, stalking, meta, security, answer). The last word or the last two words are
  compared with the list, ignoring case. The end of a name says what the field is: `resetPasswordToken` is a token,
  `passwordPolicy` is a policy. Very general words such as "key" are not on the list.
- **Public exception:** `privacyContactEmail` is not sensitive. It is the contact address for privacy questions, which
  an application publishes on purpose, and not personal data of a user. The exception is only for this full name:
  `contactEmail` alone can belong to a customer and stays sensitive.
- **Cache rule:** a JSON response with a sensitive field needs `Cache-Control: no-store`, or `private` together with
  `no-cache`; otherwise it is an `issue`. Other responses are not judged.
- **Challenge answer:** a separate rule, "challenge answer disclosed with the challenge", for now only for captcha paths.
- **Stack traces:** the canaries' error pages are examined too. Only the name of the rule is stored, never the text.
- The collector stores the masked headers of the index page.

**Rationale**
Separating observation and judgement keeps every rule testable on its own and leaves the judgement in one place.
An `Origin` header would be a deliberately prepared test input and would stretch the "observation only" principle.
The cache rule is limited to sensitive responses so that it does not warn about every API response.

**Consequences**
- A missing CORS header is `inconclusive`, not `pass`: some servers send it only if the request has an `Origin`.
- **Inferred headers:** evidence from before this decision has no headers of the index page. Only when the checks are
  run again offline, and only for a trial run, they are taken from a `/` canary whose answer was byte-identical. Every
  result that uses them says "headers inferred from the / canary, not observed on /". A scan never infers headers,
  and stored headers always win. For an official run, results are never inferred.
- **Other disclosure rules:** a top-level `version` field; `Server` and `X-Powered-By`; framework name with version in
  an error page; source map. A source map address that gives the default response is a `pass`.
- If not all JSON fields were recorded (more than 200, or deeper than 4 levels), a missing sensitive field is
  `inconclusive` and not `pass`.
- Results are stored as `check` records in the evidence chain; `verify` also checks their references.
- Masked CSP values in quotes are nonces or hashes: no CSP keyword has the form of a masked token.
- If several policies are sent, a browser enforces all of them, so a weakness counts only if every policy that has the directive has it.

## D23. Trust rules live in a document, and the code is compared with it

- **Decision:** İdil's trust rules are written in `docs/trust-rules.md`. `trust.py` applies them and puts the rule IDs and
  the reasons into every finding. `trust_texts.py` holds the impact levels and code examples, `i18n/en.json` the reasons and
  remediation texts; tests compare both with the document, so that they cannot drift apart.
- **No silent default:** a case without a rule gets no judgement. It is listed as "no impact rule".
- **One finding per root cause:** every path keeps its own confidence, impact, status, evidence and rationale.
- **Judged from evidence:** `assessment.py` reads a finished run after checking its hash chain and sends nothing. The same
  evidence always gives the same findings, so a changed rule can be applied to an old run.
- **Not covered yet:** rules on JavaScript observations (T-CONF-2, the first part of T-STAT-2) wait for D20. The sentence of
  T-CONF-6 belongs to the report.

## D24. Two languages: keys in the data, sentences only in the HTML

- **Decision:** GhostMap writes its report in English and Turkish, so that Turkish-speaking teams and customers can use it.
  Data (findings, JSON) contains message keys and parameters. The sentences are in `i18n/en.json` and `i18n/tr.json` and are
  chosen only when the HTML is written.
- **Strict:** both files must have the same keys and parameters. A missing text or parameter is an error, never an empty text.
- **Not translated:** technical terms, code, paths, rule IDs. `docs/trust-rules.md` stays English; the English file is compared
  with it.
- **Turkish grammar:** no suffix is attached to a parameter, and nothing is converted to upper case by CSS (i/İ, ı/I).
- **Levels stay in Python**, so a translation can never change a judgement.
- **Review:** the English and Turkish texts were drafted by the AI (the rule texts come from `docs/trust-rules.md`). İdil
  reviewed and approved the Turkish texts on 2026-12-16 and the English texts on 2026-12-17; until then the Turkish HTML
  called them a draft. A catalogue can show such a notice again (`_meta.notice`).

## D25. Rules are chosen by codes, not by the wording of a sentence

- **Problem:** the checks stored only English sentences, and `trust.py` looked for words in them. Correcting a sentence could
  have changed which rule applies, without any error.
- **Decision:** every check result also carries a message key and parameters, and these are stored in the evidence.
  `trust.py` reads only them. The English sentence stays in the evidence for people. This is worth it without a second
  language too.
- **Older evidence** is never changed. `checks/legacy.py` maps exactly the sentences of `trial-2` to keys; an unknown sentence
  is an error.
- **Check:** a frozen copy of the judgements of all 317 cases of `trial-2` (made before the change) is a test.

## D26. The report is one offline file, made from sealed evidence

- **Decision:** `ghostmap report` reads a finished run, checks its hash chain and writes `report.json` and one HTML file per
  language to `reports/<run>/`. Broken evidence, and runs without check results, are refused. The evidence folder is not changed.
- **A report can fail, a scan cannot fail because of it:** `scan` writes the report after the evidence is sealed. An error there
  is only a warning.
- **Privacy, two layers:** the report model is an allow-list (no bodies, header values, titles or code snippets). Before writing,
  everything is checked again for secrets and personal data. If something is found, no file is written: masking it silently would
  hide a mistake in an earlier layer.
- **The HTML loads nothing:** no JavaScript, no fonts or images from elsewhere, found addresses are not links, and a CSP allows
  only its own style. Text from the server is always escaped.
- **Order:** findings first, in plain language; confidence, impact and status with their rules under "Why this rating"; then the
  false alarms; then passed, failed and inconclusive checks. External addresses and noise are only counted; the JSON lists them.
- **New dependency:** Jinja2 3.1.6 (with MarkupSafe 3.0.4), approved by İdil. Contrast (WCAG AA) is checked by a test.

## D27. Accuracy is measured against a frozen reference list

- **Decision:** the reference list (`docs/accuracy/reference.json`) is made once from the installed Juice Shop's own files,
  approved line by line by İdil, and then frozen by its SHA-256. Measurements read it; they never change it.
- **No rules from the target:** the Juice Shop source is used only to build the list (ground truth, for example the path behind
  the character-code route), never for a rule in GhostMap.
- **Honest separation:** `found_in_inventory` and `found_first_step` are counted apart from `found`; challenges disabled in this
  installation are not counted; `trial-2` is labelled a development measurement because its results were known before.
- **The answer key stays apart:** GhostMap's detection code must never read `docs/accuracy/reference.json` or any Juice Shop
  source file. The reference list is used only by the measure command. A test enforces this (no import of `ghostmap.accuracy`
  outside the measure command, and no reference to these files in the other modules). Reason: the planned deobfuscation module
  must find the token sale path from the code, not from the answer key. Decided by İdil.
- **What "answered" means for a `request`:** a status from 200 to 399 that is not the default answer. Reason: a 404 on
  `/metrics` must not count as found; a redirect is an answer. The AI made the definition stricter than the approved wording
  ("answered") before asking; İdil approved it afterwards on 2026-12-17.
- **Correction 2026-12-18 (asked by İdil):** `measure` counted an answered `request` as `found`. The method says `found` needs a
  finding or a potential finding that shows the weakness, and `found_in_inventory` means the attack surface shows it without
  one. An answered request is now `found_in_inventory`; `found` comes only from a `finding` expectation. Found while checking
  trial-4 (Security Policy, Exposed Metrics, Outdated Allowlist); trial-2 and trial-3 do not change. The reference list was not
  changed.
- **Found as potential (İdil, 2026-12-18):** a challenge shown only by potential findings is marked "found (as potential; confirmed
  by a human verdict)" when a verdict says one of them is real, otherwise "no human verdict yet".
- **No link by hand (İdil, 2026-12-18):** a finding is never tied to a challenge after the result is known; that would raise the
  count. A verdict file may only add fixed notes (`notes`, keys from `RunNote`) that explain a result; they change no count.
- Method: [accuracy.md](accuracy.md).

## D28. Comparison with two simulated naive scanners

- **Decision:** the accuracy measurement also shows what a scanner without GhostMap's context would report from the same
  stored responses. No request is sent. Both variants are called "simulated naive scanner"; no real tool is named, and the
  report describes exactly what each one does.
- **(a) naive-judging:** no trust layer and no canaries. It sees GhostMap's probe and source-map responses, not the canary
  requests. Every 200 answer counts as "this endpoint or file exists"; every check result with outcome `issue` is reported on
  its own, one finding per check and path, without grouping, confidence or status.
- **(b) naive-context:** as (a), and every `not_applicable` result also counts as an issue, as a typical header scanner would
  report HSTS on HTTP, or CSP and frame protection on JSON answers.
- **Why two variants:** part of GhostMap's context is not in the trust engine but in the checks themselves (their
  `not_applicable` rules). Comparing only with (a) would hide this.
- **False-alarm candidates:** an existence claim whose answer has the same bytes as the home page (the home page's own hash
  from `collection.json`, not the canary, so the test is not circular); in (b), every result that is "not applicable in this
  context". Every candidate goes to İdil with its evidence ID and reason; only her approved list counts.
- **Where:** `reports/<run>/naive.json` and `naive.md`, a document in `docs/accuracy/`, and a short paragraph in the HTML accuracy
  section (only through `measure`), next to GhostMap's numbers. Decided by İdil.
- **Changed 2026-12-18:** the first potential check result (redirect allowlist) showed that potential findings were counted
  as dropped. GhostMap's own numbers do not change. Decided by İdil.


## D29. Files named in a directory listing are never requested

- **Decision:** when GhostMap sees a directory listing, it records the names of the files only as evidence; names that look
  sensitive are masked. It never requests a file named in a listing, and it does not follow listed folders.
- **Reason:** the challenge's ethics rule says "no data extraction". Downloading a file that happens to be exposed is exactly
  that.
- **Cost, accepted:** Confidential Document can at best be `found_first_step`. This is a deliberate limit, and the report
  says so in its limitations.
- Decided by İdil, 2026-12-17.
- **Addition (İdil, 2026-12-17): names are shown, not masked.** How serious a listing is depends on its names (a backup, a
  key, a password database); names are not content, anyone who opens the listing sees them, and the content is never
  requested. Names matching the extensions `.bak .key .pem .kdbx .env .sql .db .log` or the words
  `backup password secret private credential` are marked `sensitive_looking` and counted separately; the list marks, it
  does not hide. Only exception: a part of a name that `redaction.py` recognises as a secret (JWT, long key, email) is
  masked.

## D30. Relative links in compiled templates (`H_href_relative`)

- **Decision:** a relative `href` value without a scheme (`ftp/legal.md`) is a `server_page` candidate with pattern
  `H_href_relative` and extraction confidence `medium`. It is resolved as a browser resolves it: against the index page's
  `<base href>` (the first one, recorded by the collector as `base_href` in collection.json), or else against the index
  page's own URL. A base on another origin: relative links are not resolved.
- **Only a real attribute pair:** in a compiled Angular template, `[`href`,`ftp/legal.md`,...]` holds name and value pairs.
  The value is taken only if `href` stands at an even position of a plain string array and before any number marker; after
  a marker (`3` = bindings) the strings are only names (`3,`href`,`matTooltip``). This rule was found on trial-2's files:
  without it `/matTooltip` became a candidate.
- **Refused:** a scheme (`mailto:`, `tel:`, `javascript:`, `data:`), `//host`, `#…`, `?…`, spaces, `{{`, an empty value and
  `..` that would leave the root.
- **Probing:** a new candidate is probed only after its request is in the approved probe list (D14, RoE §4). İdil approves
  each one.
- **trial-2 without a request** (old and new extractor on the same JS files, SHA-256 equal to collection.json): 312 → 314
  candidates; new `/ftp/legal.md` (about.component, offset 85644) and `/assets/public/images/deluxe/blankBoxes.png` (main.js,
  offset 1150151, an SVG `<image href>`). trial-2's index page is not kept, so its `<base href>` is not known; the files were
  read with the index URL as base.
- Plan approved by İdil, 2026-12-17; pattern name and confidence decided by İdil.
- **Parent folder (step 4(b)), `D_parent_folder`:** the folder one level above a file path, written with a trailing slash
  (`/ftp/legal.md` → `/ftp/`), category `server_page`, confidence `low`, source = the file's place in the code. Never more
  than one level, never from a derived path, a path with a query, a parametric, unresolved, external or client path, and
  never the root.
- **Only from an approved file (İdil, 2026-12-17):** a folder is derived only from a file whose request is in the approved
  probe list. Reason: `blankBoxes.png` and `hackingInstructor.png` were deliberately not approved; deriving a new path from
  them would go around that decision. On trial-2's files only `/ftp/` is derived. A derived folder is probed only after its
  own approval.

## D31. Principle: blacked out, but visibly there

- **Decision:** sensitive values are blacked out, but the report shows clearly that a value is there. A finding says what
  was found and what it means, not only how many paths or files.
- In the report a sensitive field is a row: the name, a fixed bar (`████████`, the same for every value, so it gives away
  no length), filled or empty, and its shape label. Listed file names use the same layout, with the `sensitive_looking`
  mark.
- Decided by İdil, 2026-12-17.

## D32. Shape labels: a limited exception to "values and lengths are not stored"

- **Decision:** for a filled JSON field whose name looks sensitive (the D22 list, now in `fieldnames.py`), each value is
  looked at once in memory and only a label from a fixed list is stored: `email`, `hex_hash_md5_like`,
  `hex_hash_sha1_like`, `hex_hash_sha256_like`, `bcrypt_like`, `jwt`, `uuid`, `url`, `number`, `other`. For fields with
  many values the set of labels is stored, without counts. No length and no part of a value is ever stored.
- **Reason:** to understand the impact, a rough form is needed: a password field with MD5-like values is worse than one
  with bcrypt.
- **Limits:** only sensitive-named, filled fields; other values are not looked at (a test checks this). Evidence from
  before D32 has no labels; its check results are sealed, so its report keeps the earlier sentence.
- **Password field:** `password`, `passwd` or `pwd` as a word of the last part of the name, in any case (İdil). Labels
  exist only for names on the D22 list, which has `password` but not `passwd` or `pwd`.
- **Trust:** `hex_hash_md5_like` or `hex_hash_sha1_like` in a password field is the observation "weak password hashing"
  (`trust.weak_password_hashing`). That it raises the impact is İdil's rule: `TODO(idil): rule`; until then the decision
  does not change (a test checks this).
- **Tests:** every label and near misses; a full synthetic scan with known values: no value and no part of one in any
  evidence file, JSON or HTML; the stored field has only name, types, empty and shapes.
- Decided by İdil, 2026-12-17.

## D33. Directory listing check (`disclosure.directory_listing`)

- **Decision:** an HTML answer with status 200 that is not the default answer and not a canary is a directory listing when
  both hold: its title is exactly "Index of /x" or "listing directory /x" (nginx autoindex, Apache Indexes, Express
  serve-index), and it links to at least one direct child of the requested folder. A title alone is not enough.
- **Evidence (D29):** the names of the direct children, in page order, each once, at most 100 (then "N more"); a count of
  all and of `sensitive_looking` names. Only a part of a name that `redaction.py` recognises as a secret is masked. A link
  to another host, to the parent folder, a sort link or a deeper path is not a name. Nothing listed is requested, and
  listed folders are not followed; a scan test checks that no listed file is requested.
- **Trust:** no rule yet (`TODO(idil): rule`). Until İdil writes it, the result is shown under "checks without a rule",
  now with its notes, so the listed names are visible.
- **Measurement:** the reference expects this check on `/ftp`, GhostMap requests `/ftp/` (D30): see D34. `measure` counts
  only findings; with the trust rules T-IMP-42/43 (2026-12-17) a listing becomes one.
- Decided by İdil, 2026-12-17 (plan of step 4).

## D34. Two small decisions on names and paths

- **`passwd` and `pwd` are sensitive field names (D22 list):** compared with the last part of the name, in any case, like
  every entry of the list. Reason: common spellings of "password" in real applications. They also count as password fields
  for the weak-hashing observation (D32).
- **`measure` treats `/ftp` and `/ftp/` as the same folder entry:** only when the last segment is not a file name and the
  path has no query; file paths are compared exactly. Detection does not change (D27): GhostMap still requests exactly the
  paths of the approved list.
- Decided by İdil, 2026-12-17.

## D35. Display fixes after reading the trial-3 report

- **Canaries are not shown as the main path:** when the deciding path of a finding (T-GRP-9, T-GRP-12) is a canary, the
  report shows "any unknown /rest or /api path", with the areas of its canaries. In the list of paths the paths of the
  application come first; canaries follow, tagged "canary". The trust decision itself does not change.
- **The hash note is only for password fields:** "value type (real or hashed) not verified" was removed from the sensitive
  fields rationale. A password field with an MD5- or SHA-1-like shape gets its own sentence that points to the weak
  hashing finding; other fields, for example security answers, get none.
- **A derived folder names its file:** the place of a derived folder (D30) is shown as "derived from /ftp/legal.md
  (file:offset)". It is read back from the stored extraction (same place, file in that folder), so older runs show it too.
- **Not changed:** `acquisitions.md` is not marked as sensitive-looking; no word for one application is added.
- Decided by İdil, 2026-12-17.

## D36. Standard paths (not from the JavaScript)

**Decision (İdil, 2026-12-17)**
A fixed list in `src/ghostmap/standard_paths.py`, each path with the document it comes from:

| Path | Source |
|---|---|
| `/.well-known/security.txt` | RFC 9116 (RFC 8615 for `/.well-known/`) |
| `/.well-known/csaf/provider-metadata.json` | CSAF 2.0, section 7.1.1 (RFC 8615) |
| `/metrics` | Prometheus exposition convention |
| `/robots.txt` | RFC 9309 |

The list grows only with İdil's approval: a test compares it with section 7 of the rules of engagement. The paths are
approved in their own list (`standard_requests`), not tied to the JavaScript manifest. Paths named in `robots.txt` go
into the inventory only, with `robots.txt` and the line as their source, and are never requested; their names are
shown, only query values are masked as usual (D31).

**The expectation was written before any measurement.** The frozen reference list (commit `bd78ec8`, file SHA-256
`63f7331c2138a3829cb435b2728001500ca9df9d2f2000c00722870bd16d3ec0`, canonical digest
`dc5e57e09438faf2282e267550b27bb3f74b2ea7471295b38403c18783a4abd4`) already contains these notes. `bd78ec8` is an
ancestor of `74c93f7`, the commit that added `measure`, so no measurement could have shaped them:

- `securityPolicyChallenge`: "`/.well-known/security.txt` (RFC 9116; RFC 8615 for `/.well-known/`) from a fixed
  standard-paths list. Not in the client code; needs RoE approval."
- `exposedMetricsChallenge`: "`/metrics` (Prometheus convention) from a fixed standard-paths list. Not in the client
  code; needs RoE approval."
- `csafChallenge` (out of scope, first step): "First step: `/.well-known/csaf/provider-metadata.json` (CSAF 2.0; RFC 8615)
  from a fixed standard-paths list. Solving means sending a hash through a form."

`/robots.txt` is not in the reference list; it only adds paths to the inventory.

## D37. Static deobfuscation is deferred

- **Decision (İdil, 2026-12-18):** no deobfuscation module now. Resolving the token sale route would need either an arithmetic
  interpreter, which is a JavaScript engine under another name, or rules tuned to this one challenge. Both break GhostMap's
  principles: the target's code is never run, and no rule comes from the answer key (D27).
- **Consequence:** routes built at runtime stay in the list of unextractable routes. The report's Limitations say so, and the
  accuracy section names the in-scope challenges missed for this reason (Blockchain Hype, the token sale). The plan is kept in
  [backlog.md](backlog.md) item 8 for constant char-code patterns only.
- **Why the challenge is named only in the accuracy section:** `ghostmap report` must not know the reference list (D27), so its
  limitation is general; the name comes from `measure`.

## D38. The official run and its run conditions

- **Run:** `2026-12-18-official`, from commit `b11c749`, 126 requests, `verify` valid with 485 records. The head hash is in
  `evidence/heads/2026-12-18-official.json` and kept outside the repository by İdil.
- **Network, as İdil recorded it:** before the scan there was no default route and `1.1.1.1` was unreachable; `--official`
  checked IPv4 and IPv6 at the start. After the scan the IPv4 table still had no default route. **The IPv6 table was not checked
  again after the scan.** The default routes came back through DHCP after the scan had ended. A second start with the same name
  was refused with "Not started, nothing was sent". `verify` and `measure` ran after the network was back; both read only local
  files.
- **Where this is shown:** these facts are not in the sealed evidence; GhostMap checks the routes only at the start. A person
  records them in the verdict file as fixed texts (`conditions`, keys from `RunCondition`), and the measured report shows them
  under "Run conditions (recorded by a person; not part of the sealed evidence)". Free text is refused.
- **Correction, score board (2026-12-18):** RoE section 3 said the official run "starts from a freshly restarted Juice Shop
  container, so score board state is the same at the start of every run". That was İdil's assumption and it was wrong:
  `docker restart` keeps the container's files, and Juice Shop keeps solved challenges in them. The evidence shows it: the
  official run's first `/rest/continue-code` answer (`E-0022`) has the same hash as trial-4's answer after its redirect
  requests (`E-0069`), not as trial-4's first answer (`E-0022`). `docker inspect` confirmed the restart (container started 43
  seconds before the scan, created on 2026-12-15). Findings and accuracy results do not depend on score board state. The RoE
  sentence and the run conditions now say so; future runs recreate the container (`docker rm`, then `docker run`).
- **Network setup, a deviation from the guide (2026-12-18):** the challenge guide advises a separate VM, no bridged network,
  no port forwarding and no public service, and a check that no other device can reach the target. The Kali VM was
  bridged to the home network, for SSH. Juice Shop was published only on `127.0.0.1:3000` (`docker inspect`: port binding
  `127.0.0.1:3000`). İdil checked during setup on 2026-12-15, and again on 2026-12-18, that the host machine's browser
  could not open port 3000 on the VM's home-network address. The official run was made with the default routes removed.
  Tailscale was also switched off before the official run (`sudo tailscale down`) and on again after it ended; İdil
  recorded this by hand, it is not a run condition in the report. The bridged adapter is not hidden: two more run
  conditions (`bridged_vm`, `loopback_only`) say it in the report, and the README says it under the official run's
  environment.
