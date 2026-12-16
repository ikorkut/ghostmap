# Story notes

Material for the narrative README that will be written before the submission. Every important moment is added here.

- **Source map false alarm avoided:** `/main.js.map` returned 200 but was byte-identical to the canary (SPA fallback). A
  naive scanner would have reported "source map exposed".
- **Manual spot check:** real API service bases were being discarded as noise (1 of 12 checked candidates was wrong).
  Fixing it, together with resolving `this.host` in the same step, more than doubled the probeable surface (16 → 37
  candidates before review).
- **localStorage token observation:** found by reading a snippet during the manual review; it became a planned feature (D20).
- **Embedded RPC keys:** they look like public library defaults (not verified yet). A secret scanner would cry "leaked
  keys"; context matters.
- **`/rest/memories/`:** returns user-related field names (`email`, `password`, `totpSecret`, `deluxeToken`) without
  authentication. Pending Trust evaluation.
- **First trial run (2026-12-16):** 99 requests, 34/34 approved probes, 0 late redactions, stable baseline, chain valid.
- **First checks on the trial evidence (offline, no new request):** no CSP and no `Referrer-Policy` on 9 HTML pages,
  `Access-Control-Allow-Origin: *` on all 35 judged paths. 35 paths became one result, not 35 findings. "No cookie seen"
  is reported as inconclusive and not as passed, because GhostMap only looks without a session.
