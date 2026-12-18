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
- **A wrong `pass` in our own CSP check:** with two policies on one page (one with `unsafe-inline`, one that does not
  restrict scripts at all), the first version compared the two lists of weaknesses, found nothing in common and reported
  `pass`. Found in review before any use; fixed and tested. A security tool's false "all clear" is worse than a false alarm.
- **Missing data must not look like a pass:** JSON fields deeper than 4 levels were left out without a trace, so the
  sensitive field check could have passed on data it never saw. The cut is now recorded and gives `inconclusive`.
- **A name list that was too literal:** `geoStalkingMetaSecurityAnswer` in the application configuration was missed,
  because only exact names counted. Instead of one more exception, names are now split into words and the end is compared.
- **Second trial run (2026-12-16):** 98 requests, 34/34 approved probes, 0 late redactions, stable baseline, chain valid.
  All 34 probes gave the same status, type and size as in the first run; only `/rest/captcha/` and `/rest/languages`
  had other content.
- **`/rest/memories/`, second look:** without authentication, `email`, `password` and `deluxeToken` are filled in at
  least one record; `totpSecret` and `lastLoginIp` are empty in all of them. Recording "empty or not" answered the
  question without storing a value. Whether the filled values are real or masked is not known. Pending Trust evaluation.
- **Error pages talk too much:** the 500 pages for unknown `/rest` and `/api` paths contain a JavaScript stack trace and
  the framework version. The canaries, sent only to detect soft 404s, found this as a side effect.
- **Inference confirmed:** the index page's own headers are the same as those inferred from the canary, except the date.
- **From 317 cases to 9 findings (trial-2, offline):** 76 observed problems became 9 findings, one per root cause: 2 high,
  3 medium, 4 low. 84 cases do not apply, 5 are inconclusive, 1 is an avoided false alarm (`/main.js.map`). No case was left
  without a rule.
- **Two principles instead of exceptions:** the first rules would have rated İdil's own examples wrongly (the captcha body
  changes every time, so it looked uncertain). Instead of exceptions, İdil wrote a principle: confidence is about the property
  the check looks at, not about the whole body. Later İdil also limited "different from the canary" to claims of existence.
- **The tool lowers its own confidence:** "no version field" for the application configuration is a `pass` with low
  confidence, because not all fields of that response were recorded.
- **A hidden weakness found by translating:** preparing a Turkish report showed that the trust engine chose its rules by looking
  for words in English sentences. A corrected typo could have changed a rating without any error. Now every check result has
  a code. Proof that nothing else changed: all 317 cases of `trial-2` get the same confidence, impact, status and rule IDs.
- Privacy gate stopped the first report: a URL ending in access_token= looked like a secret. It turned out to be a
  placeholder, not a real token, and was explicitly allow-listed after review.
- **Tests that tested nothing:** 19 protections were broken on purpose in a copy of the code. Six changes were not noticed at
  first: five missing tests (now written) and one change without effect, because the check refuses that case anyway.
- Manual verification caught a parsing bug: İdil counted 18 disabled challenges on the Score Board, the script found 15. Three
  entries used a different YAML indentation and the regex missed them. The script now uses a real YAML parser.
- The before/after comparison caught a false path: the first version of the relative-link rule read the Angular attribute
  name matTooltip as a link. Comparing old and new extractor output on real files found it before any request was sent.
- **A limit kept on purpose:** in trial-3 the listing of `/ftp/` showed `acquisitions.md`, and GhostMap did not mark it as
  "looks sensitive". Adding that word would have made the result better, but only for Juice Shop: it would be working
  towards the test. The list of sensitive-looking names stays general, and the miss stays visible.
- **A human check outside the tool:** GhostMap reported "weak password hashing" only as potential, because a 32-hex shape
  alone cannot prove MD5. İdil copied the Juice Shop source out of her own local container (`docker cp`) and found the
  unsalted MD5 in `lib/insecurity.js` and its use on the password field in `models/user.js`. Her verdict is "real"; the tool
  output stays potential, the detection code still never reads the source (D27), and the reference list did not change.
- **A rule changed after seeing the score, and the report says so:** the development measurement showed Outdated
  Allowlist as missed because of GhostMap's own D11 rule (only one redirect variant). İdil changed the rule so that every
  redirect destination written in the code is checked, but the reference list stayed frozen, and every accuracy section
  now states the change. The redirect finding is only potential and never says "outdated": that is a human judgement.
- **Read-only requests changed the target:** in trial-4 the answer of `/api/Challenges/` differed between the two attempts.
  The first attempt came before GhostMap's redirect requests, the second and third after them, and the second and third were
  identical. Most likely the redirect requests marked challenges as solved in Juice Shop's score board during the scan. Even
  GET requests that only read can change the state of the target, which is why every official run starts from a freshly
  restarted container. *(This last part was wrong; see "A restart is not a reset" below.)*
- **A measurement that was too kind:** İdil asked which record made Security Policy and Exposed Metrics "found". The answer was
  an answered request, but GhostMap had no finding that says "security.txt exists" or "metrics are public". By the method's own
  definition that is `found_in_inventory`. The count was corrected (found 4 → 1); the reference list stayed frozen.
- **Saying no to a feature:** the plan for deobfuscation showed that it would not find the one route it was meant for unless
  GhostMap ran the target's arithmetic, which would be a JavaScript engine under another name. İdil deferred it and wrote the
  limitation into the report instead: an honest miss is better than a tool that runs the code it inspects.
- **The official run, offline:** İdil removed the IPv4 and IPv6 default routes by hand (`ip route del default`, not switching
  networking off), restarted Juice Shop and ran `--official`. GhostMap checked both tables at the start; after the scan İdil
  checked the IPv4 table, but not the IPv6 table. That gap is written into the report rather than smoothed over. DHCP brought
  the routes back after the scan. A second start with the same name was refused before anything was sent: evidence is never
  overwritten.
- **Same results as trial-4:** the official run gave the same findings, inventory, accuracy counts and naive candidates as the
  development run. The only differences are the random canary path and two fewer third attempts.
- **A restart is not a reset:** comparing the official run with trial-4 showed that the official run's first
  `/rest/continue-code` answer was the same as trial-4's answer *after* its redirect requests. `docker restart` had kept the
  container's files, so the challenges solved by the development runs were still solved. İdil had assumed a restart resets
  the score board and wrote that into the rules of engagement; she corrected her own sentence instead of hiding it. The
  results do not depend on the score board, and future runs will recreate the container.
- **Writing down a deviation:** the challenge guide says not to use a bridged network. İdil's VM was bridged, for SSH. The
  target was bound to `127.0.0.1` only and the official run had no default route, but that does not make it what the
  guide asked for. İdil chose to write the deviation into the report and the README instead of leaving it out.
  Tailscale, a second way into the VM, was switched off with `sudo tailscale down` for the official run and on again after it.
- **Publishing the evidence:** before the official evidence went into the public repository, every file was scanned for
  anything personal or secret. The only IP addresses were the target, Docker's default gateway inside a Juice Shop error
  title and a public resolver named in a run condition. Anyone can now run `verify` on the same bytes and get the same
  head hash: the claim "tamper-evident" can be checked by a stranger, not only by its author.
