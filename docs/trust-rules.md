# Trust rules

**Status:** read and approved by İdil on 2026-12-16. `trust.py` implements exactly this document, nothing more.
Added after that reading: T-CONF-11, T-IMP-41 and the note on the origin `null` (approved by İdil), section 9 (pending
review), and on 2026-12-17 the rules for directory listings and weak password hashing (T-CONF-12, T-IMP-42 to T-IMP-44,
T-GRP-13, T-GRP-14, T-REM-15, T-REM-16; decided by İdil), and the redirect allowlist rules (T-IMP-45, T-GRP-15,
T-REM-17).

These rules were drafted in discussion with AI assistants (a chat assistant and Claude Code). Every rule was decided and
approved by İdil, who can explain each of them.

Where a rule is missing, the document does not decide: such a case is shown as "no impact rule".

Every rule shows who wrote it:

| Label | Meaning |
|---|---|
| decided by İdil | İdil decided the level and the rationale (drafted in discussion with an AI assistant). |
| level by İdil, rationale drafted by AI, reviewed by İdil | İdil set the level (or the rule), the AI worded the rationale. |
| proposed by AI, approved by İdil, reviewed by İdil | The AI proposed the level (or the rule) and the rationale, İdil accepted the proposal. |
| proposed by AI, approved by İdil | The same, but added after İdil had read the whole document. |
| level decided by İdil; rule ID or wording proposed by AI, approved by İdil | İdil decided the level; the AI proposed to give it its own rule ID or proposed the wording, and İdil approved that. |

Every decision carries the IDs of the rules that were used and a short reason (T-EXP-1).

## 1. Observation confidence

How sure are we that the observation is right?

| ID | Level | Rule | Reason | Written by |
|---|---|---|---|---|
| T-CONF-1 | high | Same status code and same result of the check in both passes, and the data the check needs is complete. A claim that something exists also needs a response different from the canary (see below). | Repeated, nothing missing, and for a claim of existence not the default answer. | level by İdil, rationale drafted by AI, reviewed by İdil |
| T-CONF-2 | high | The observation is directly visible in the JavaScript code. | The code itself is the evidence. | level by İdil, rationale drafted by AI, reviewed by İdil |
| T-CONF-3 | medium | The result of the check differs between the attempts, there is only one attempt, or the observation rests on an inference. | Seen, but not confirmed. | level by İdil, rationale drafted by AI, reviewed by İdil |
| T-CONF-4 | low | `unstable` (different status codes between the passes), or the data is partly missing (see T-CONF-8). | The server disagrees with itself, or part of the picture is missing. | level by İdil, rationale drafted by AI, reviewed by İdil |
| T-CONF-5 | inconclusive | No data to decide: timeout, not probed, or the required fields are missing. | Not seeing something proves nothing. | level by İdil, rationale drafted by AI, reviewed by İdil |
| T-CONF-6 | – | `stable` alone is not certainty. The report says so. | `/rest/languages` was `content_varies` in the first trial and `stable` in the second. | decided by İdil |
| T-CONF-7 | principle A | Confidence is measured by the consistency of **the property the check looks at** (the result of the check), not of the whole response body. | A changing body says nothing about a property that stays the same. | level by İdil, rationale drafted by AI, reviewed by İdil |
| T-CONF-8 | principle B | Missing data can hide a problem, but it cannot remove a problem that was seen. It lowers the confidence of a `pass`, but not of an `issue`, as long as the observed problem does not depend on the missing part. | An observed problem stays observed. | decided by İdil |
| T-CONF-9 | at most medium | The closing canaries show `drift`: this applies to every observation of the run. Reason in the rationale: "baseline drift: measurement conditions changed during the run". | "Different from the canary" is then not certain. | proposed by AI, approved by İdil, reviewed by İdil |
| T-CONF-10 | priority | If several confidence rules apply, the lowest confidence wins. T-CONF-9 and T-CONF-11 are applied last and set the upper limit. | One weak point is enough to make an observation less certain. | level by İdil, rationale drafted by AI, reviewed by İdil |
| T-CONF-11 | at most medium | The closing canaries could not be completed: this applies to every observation of the run. Reason in the rationale: "baseline could not be checked at the end of the run". | Without this check, drift cannot be excluded. | proposed by AI, approved by İdil |
| T-CONF-12 | medium | The observation rests only on the shape of a value (D32): a value that looks like an MD5 or SHA-1 hash may also be a random ID. | The form is seen, its meaning is assumed. | level decided by İdil; separate rule ID proposed by AI, approved by İdil |

**When "different from the canary" is needed (T-CONF-1)**, decided by İdil: only for claims of existence ("this endpoint
or file exists"), for example a source map. It is not needed for checks that judge properties of a response (headers, error
content, fields): the server's default response is a real response too, and its properties were really observed.

**What follows from T-CONF-1 and T-CONF-7 (all high)**, decided by İdil:

- **Captcha:** the body changes with every request, but "the answer field is filled" is the same in every attempt.
- **Index page:** the request for `/` and a `/` canary returned the identical page with the same result of the check, so the
  properties of this page were observed twice, independently.
- **Canaries:** both opening canaries of an area are real responses of the server. If they give the same result of the check,
  its property was observed twice.

## 2. Impact

How much does it matter? Each problem has a default level; context can change it.

| ID | Problem | Level | Reason | Written by |
|---|---|---|---|---|
| T-IMP-1 | Sensitive fields, without a session, at least one is filled | high | Anyone can read the data. | level by İdil, rationale drafted by AI, reviewed by İdil |
| T-IMP-2 | Sensitive fields, all of them empty | medium | No data is exposed now, but the interface is built to return it. | level by İdil, rationale drafted by AI, reviewed by İdil |
| T-IMP-3 | Stack trace | medium | Anyone without a session can trigger it with an unknown `/rest` or `/api` path, and it shows the internal structure (file paths, framework). | decided by İdil |
| T-IMP-4 | Challenge answer delivered with the challenge | medium | A script can read the answer from the same response. | level by İdil, rationale drafted by AI, reviewed by İdil |
| T-IMP-5 | No CSP on the main HTML page (`/`) | medium | The main application page has no additional layer against XSS. | decided by İdil |
| T-IMP-6 | No CSP, only on error pages | low | Error pages are not where users work. | level by İdil, rationale drafted by AI, reviewed by İdil |
| T-IMP-7 | Framework version in an error page | low | Helps an attacker to choose, but is no weakness by itself. | level by İdil, rationale drafted by AI, reviewed by İdil |
| T-IMP-8 | Version field (`application-version`) | low | As T-IMP-7. | level by İdil, rationale drafted by AI, reviewed by İdil |
| T-IMP-9 | No `Referrer-Policy` | low | The default of current browsers is safe. | decided by İdil |
| T-IMP-10 | `Access-Control-Allow-Origin: *` without credentials | low | Browsers do not send cookies to such endpoints cross-origin. | level by İdil, rationale drafted by AI, reviewed by İdil |
| T-IMP-11 | Sensitive response without `no-store` (cache rule), alone | low | Needs another condition to do harm. | level by İdil, rationale drafted by AI, reviewed by İdil |
| T-IMP-12 | Combination: T-IMP-10 and T-IMP-11 on an endpoint that returns sensitive data without a session | named in the rationale of that endpoint's finding as a factor that increases the impact | Any website can read the data through the browser of a visitor, and the data can stay in a cache. CORS `*` matters most where only the visitor can reach the server (local network, localhost); otherwise an attacker can read the data directly. | decided by İdil; the sentence on local servers: proposed by AI, approved by İdil, reviewed by İdil |
| T-IMP-13 | No `nosniff` | low | Only matters together with content that a browser could misread. | level by İdil, rationale drafted by AI, reviewed by İdil |
| T-IMP-14 | No frame protection (neither `X-Frame-Options` nor `frame-ancestors`) on the main HTML page | medium | The page users work on can be shown inside another site (clickjacking). | level by İdil, rationale drafted by AI, reviewed by İdil |
| T-IMP-15 | No frame protection on other HTML pages | low | Less to click on there. | level by İdil, rationale drafted by AI, reviewed by İdil |
| T-IMP-16 | No `Permissions-Policy` | low | An additional restriction, not a protection by itself. | level by İdil, rationale drafted by AI, reviewed by İdil |
| T-IMP-17 | Weak CSP on the main page: `unsafe-inline` without nonce or hash, `unsafe-eval`, or `*` for scripts | medium | The policy does not stop injected scripts, as if there were none (T-IMP-5). | level by İdil, rationale drafted by AI, reviewed by İdil |
| T-IMP-18 | The same weak CSP on other pages | low | As T-IMP-6. | level by İdil, rationale drafted by AI, reviewed by İdil |
| T-IMP-19 | No `object-src` or no `base-uri` | low | A gap in an existing policy. | level by İdil, rationale drafted by AI, reviewed by İdil |
| T-IMP-20 | Session cookie without `HttpOnly` | medium | An injected script could read the session. | level by İdil, rationale drafted by AI, reviewed by İdil |
| T-IMP-21 | Cookie without `SameSite` | low | Some browsers, such as Chrome, use `Lax` by default; others do not. | level by İdil, rationale drafted by AI, reviewed by İdil |
| T-IMP-22 | Cookie with a broad `Domain` | low | Subdomains receive the cookie too. | level by İdil, rationale drafted by AI, reviewed by İdil |
| T-IMP-23 | Cookie without `Secure` | low | Note in the rationale: "target is served over HTTP". | decided by İdil |
| T-IMP-24 | `Server` or `X-Powered-By` with a version | low | As T-IMP-7. | level by İdil, rationale drafted by AI, reviewed by İdil |
| T-IMP-25 | Readable source map (different from the canary, valid source map) | medium | Shows the original source code. | level by İdil, rationale drafted by AI, reviewed by İdil |
| T-IMP-26 | CORS: reflected origin or `null`, together with credentials | high | Another site can read data of the logged-in user. | level by İdil, rationale drafted by AI, reviewed by İdil |
| T-IMP-27 | CORS: `*` together with credentials | low | Browsers reject it; reported as a wrong configuration. | decided by İdil |
| T-IMP-28 | `pass`, `false_alarm`, `inconclusive` | none | There is no problem to weigh. | proposed by AI, approved by İdil, reviewed by İdil |
| T-IMP-29 | Definition: a session cookie has one of the words `sid`, `session`, `token`, `auth`, `jwt` in its name, or `sess` anywhere in it (`JSESSIONID`). A name with `csrf` or `xsrf` is never a session cookie: Angular must be able to read `XSRF-TOKEN`. | – | The value is masked, so only the name is left to recognise it. | proposed by AI, approved by İdil, reviewed by İdil |
| T-IMP-30 | Other cookie without `HttpOnly` | low | Scripts can read it, but the name does not suggest a session. | proposed by AI, approved by İdil, reviewed by İdil |
| T-IMP-31 | Session cookie with `SameSite=None` | medium | Set on purpose, so the default of browsers does not protect; the session is sent with cross-site requests. | proposed by AI, approved by İdil, reviewed by İdil |
| T-IMP-32 | Other cookie with `SameSite=None` | low | As T-IMP-31, but without a session. | proposed by AI, approved by İdil, reviewed by İdil |
| T-IMP-33 | CORS: `null` without credentials | low | Sandboxed pages can read the response, but no cookies are sent. | proposed by AI, approved by İdil, reviewed by İdil |
| T-IMP-34 | CORS: several `Access-Control-Allow-Origin` headers | low | Browsers reject the answer; reported as a wrong configuration. | proposed by AI, approved by İdil, reviewed by İdil |
| T-IMP-35 | CSP on the main page that does not restrict scripts (no `script-src` and no `default-src`), or allows them from `http:`, `https:` or `data:` | medium | The same effect as `*` (T-IMP-17). | proposed by AI, approved by İdil, reviewed by İdil |
| T-IMP-36 | The same CSP on other pages | low | As T-IMP-18. | proposed by AI, approved by İdil, reviewed by İdil |
| T-IMP-37 | `Referrer-Policy: unsafe-url` or `no-referrer-when-downgrade` | low | The header switches the safe default off: full addresses go to other sites. | proposed by AI, approved by İdil, reviewed by İdil |
| T-IMP-38 | `Server` or `X-Powered-By` without a version | low | As T-IMP-24, with less detail. | proposed by AI, approved by İdil, reviewed by İdil |
| T-IMP-39 | No CSP on a normal HTML page other than `/` | low | Not the main application page (T-IMP-5). | proposed by AI, approved by İdil, reviewed by İdil |
| T-IMP-40 | `object-src` or `base-uri` with a broad source such as `*` | low | As T-IMP-19. | proposed by AI, approved by İdil, reviewed by İdil |
| T-IMP-41 | Only a Report-Only CSP: counts as no CSP | as T-IMP-5, T-IMP-6 or T-IMP-39 | A report-only policy is present but not enforced. | proposed by AI, approved by İdil |
| T-IMP-42 | Directory listing | medium | The content of a folder is listed publicly; this makes it easy to find files that should be hidden. | decided by İdil |
| T-IMP-43 | Directory listing with at least one `sensitive_looking` name | high | What is at risk can be seen concretely. | decided by İdil |
| T-IMP-44 | Weak password hashing: a password field (`password`, `passwd`, `pwd`) with MD5-like or SHA-1-like values | medium | After a leak the passwords can be cracked easily. | decided by İdil |
| T-IMP-45 | Redirect endpoint accepts external destinations written in the code (3xx, Location exactly the `to` value) | low | Every accepted destination is a place the application sends users to under its own name; whether each is still needed is a human judgement. | level by İdil, rationale drafted by AI, reviewed by İdil |

Limits: GhostMap sends no `Origin` header (D22), so it cannot observe a reflected origin itself.

**Origin `null`:** `Access-Control-Allow-Credentials: true` in the same response decides between T-IMP-26 (with credentials)
and T-IMP-33 (without). *(proposed by AI, approved by İdil)*

## 3. Status

What do we report?

| ID | Status | Rule | Written by |
|---|---|---|---|
| T-STAT-1 | finding | The evidence shows directly that the problem exists, and the confidence is high. The impact does not matter for the status; it is visible in its own field. | decided by İdil |
| T-STAT-2 | potential | That the problem exists or does harm rests on an assumption (JavaScript observations, protection only on the client side), or the confidence is medium or low. | decided by İdil |
| T-STAT-3 | false_alarm | A signal that looks like a problem at first was disproved by evidence. This applies to a source map address and to an approved path that returned 200 but matched the canary. Example: `/main.js.map`. If the source map address returns 404, the result is `pass`. | decided by İdil; approved paths and the 404 case: proposed by AI, approved by İdil, reviewed by İdil |
| T-STAT-4 | pass, inconclusive | Taken from the check as they are. | decided by İdil |
| T-STAT-5 | (no finding) | `not_applicable` does not become a finding. The report lists it with its reason under "Checks that do not apply". | decided by İdil |

**Drift and unchecked baseline:** with T-CONF-9 or T-CONF-11 no observation is high, so no problem can be a `finding`; all of
them are `potential`. This is intended.

**Directory listing:** observed directly, so T-STAT-1 (finding) with high confidence; like every finding, lower confidence
makes it potential (T-STAT-2). Note in the rationale: "File contents were deliberately not requested (D29)." *(decided by
İdil)*

**Weak password hashing:** always potential (T-STAT-2): that the value is a password hash is an assumption. *(decided by
İdil)*

**Redirect allowlist:** always potential (T-STAT-2). GhostMap cannot know whether a destination is outdated or still
needed; that is a human judgement. The confidence stays as T-CONF-1 gives it (high when both attempts answered with
the same 3xx and the same Location). If the two attempts differ, or one of them failed, the check result is
`inconclusive` (T-STAT-4). *(level by İdil, rationale drafted by AI, reviewed by İdil)*

`false_alarm` and `pass` stay separate: the number of avoided false alarms is one of the main metrics of the report.

## 4. Grouping: one finding per root cause

A finding has main observations and, where it helps, contributing observations. Each contributing observation keeps its
own evidence IDs and is listed below the finding.

| ID | Finding | Main observation | Contributing observations | Written by |
|---|---|---|---|---|
| T-GRP-1 | Unauthenticated exposure of user data (`/rest/memories/`) | sensitive fields | cache rule, CORS | decided by İdil |
| T-GRP-2 | Exposure of security question answers (`/rest/admin/application-configuration`) | sensitive fields | cache rule, CORS | decided by İdil |
| T-GRP-3 | Any origin may read responses: one finding for the whole site | CORS `*`, with all affected paths | – | decided by İdil |
| T-GRP-4 | Verbose error handling | stack trace, with the framework version on the same error pages | T-GRP-6 | decided by İdil |
| T-GRP-5 | Framework version in error pages without a stack trace: a separate finding, low | framework version | – | decided by İdil |
| T-GRP-6 | (part of T-GRP-4) | – | A 500 with "Blocked illegal activity" counts as denied access, not as a server failure. Using 500 to deny access is a contributing observation. | decided by İdil |
| T-GRP-7 | No Content-Security-Policy: one finding for all pages | missing CSP | – | proposed by AI, approved by İdil, reviewed by İdil |
| T-GRP-8 | No `Referrer-Policy`: one finding for all pages | missing header | – | proposed by AI, approved by İdil, reviewed by İdil |
| T-GRP-10 | Sensitive fields on any other path: one finding per path | sensitive fields | cache rule, CORS | proposed by AI, approved by İdil, reviewed by İdil |
| T-GRP-11 | Every other problem without its own rule: one finding per problem | the problem, with all its paths | – | proposed by AI, approved by İdil, reviewed by İdil |
| T-GRP-13 | Weak password hashing: a separate finding per path. Root cause: how passwords are stored; the exposure of user data is an access problem. The two findings link to each other in the report. | weak hashing | – | decided by İdil |
| T-GRP-14 | Directory listing: one finding per folder | listing, with its names | – | proposed by AI, approved by İdil |
| T-GRP-15 | Redirect allowlist: one finding for the redirect endpoint. Text: "The redirect allowlist accepts N external destinations; review whether each is still needed." N counts the different destinations accepted in both attempts. The finding never uses the word "outdated". | every accepted destination as a path | – | level by İdil, rationale drafted by AI, reviewed by İdil |

**T-GRP-9, several paths in one finding:** the finding has the confidence, impact and status of the path with the highest
impact. Every path keeps its own values and is listed with them. *(proposed by AI, approved by İdil, reviewed by İdil)*

**T-GRP-12, equal impact:** if several paths have the highest impact, the path with the highest confidence decides, because
one reliable observation is enough to show the problem. The finding still shows the confidence of every path.
*(proposed by AI, approved by İdil, reviewed by İdil)*

## 5. Explainability

| ID | Rule | Written by |
|---|---|---|
| T-EXP-1 | Every decision carries the IDs of the rules that were used and a short reason. A decision without a reason is an error. | decided by İdil |

## 6. Examples (used as tests)

All examples and their rationales: decided by İdil.

| Case | Confidence | Impact | Status | Rationale |
|---|---|---|---|---|
| `/rest/memories/`, sensitive fields | high | high | finding | Access without a session, filled sensitive fields (`email`, `password`, `deluxeToken`), CORS `*`, no `no-store`. Note: "value type (real or hashed) not verified". |
| `/api/Products/`, CORS `*` | high | low | finding, part of T-GRP-3 | Public data, no credentials. |
| `/`, no CSP | high (`/` and its canary agree) | medium | finding | No additional layer against XSS on the main application page. |
| Unknown `/rest` path, stack trace | high (two canaries agree) | medium | finding | Anyone without a session can trigger it. |

## 7. Remediation

All texts: drafted by AI, reviewed by İdil.

Each text has two parts. The **principle** does not depend on a technology, so it stays valid when GhostMap is used for
other applications (v2). The **example** shows it for Express/Node. Examples are starting points and must be tested in the
application.

### T-REM-1: sensitive data without a session (T-IMP-1, T-IMP-2)

**Principle:** Require a session for the endpoint. Return only the fields that the page needs, chosen with an allow-list;
never return the complete user record.

**Example (Express/Node):**

```js
app.get('/rest/memories', requireLogin, async (req, res) => {
  const memories = await Memory.findAll({
    include: [{ model: User, attributes: ['id', 'username', 'profileImage'] }]
  })
  res.set('Cache-Control', 'no-store').json({ status: 'success', data: memories })
})
```

### T-REM-2: security answers in the configuration (T-IMP-1, T-IMP-2)

**Principle:** Keep the answers to security questions on the server. Build the public configuration from an allow-list of
keys, so that a new key stays private until somebody releases it.

**Example (Express/Node):**

```js
const { name, logo } = config.get('application')
res.json({ config: { application: { name, logo } } })
```

### T-REM-3: sensitive response without cache protection (T-IMP-11)

**Principle:** Tell browsers and proxies not to store responses with sensitive data.

**Example (Express/Node):** `res.set('Cache-Control', 'no-store')`

### T-REM-4: CORS (T-IMP-10, T-IMP-26, T-IMP-27, T-IMP-33, T-IMP-34)

**Principle:** Send no CORS header if no other site needs the API. Otherwise allow only known origins from a fixed list;
never `*`, `null` or the origin of the request without a check.

**Example (Express/Node):** `app.use(cors({ origin: ['https://shop.example'] }))`

### T-REM-5: verbose error handling (T-IMP-3)

**Principle:** Write error details only to the server log and send users a general message. Do not use development error
pages in production. Answer unknown paths with 404 and denied access with 403.

**Example (Express/Node):** replace the `errorhandler` package, which is meant for development, with your own handler:

```js
app.use((err, req, res, next) => {
  logger.error(err)
  res.status(err.status ?? 500).json({ error: 'Internal error' })
})
```

### T-REM-6: framework version in an error page (T-IMP-7)

**Principle:** Error pages must not contain the name and version of the framework.

**Example (Express/Node):** the error handler of T-REM-5 solves this too.

### T-REM-7: version field (T-IMP-8)

**Principle:** Show the version of the application only to administrators, if users do not need it.

**Example (Express/Node):** `app.get('/rest/admin/application-version', requireAdmin, showVersion)`

### T-REM-8: challenge answer (T-IMP-4)

**Principle:** Never send the answer to the client. Keep it on the server with the ID of the challenge, accept it only once
and let it expire.

**Example (Express/Node):**

```js
const id = crypto.randomUUID()
challenges.set(id, { answer, expires: Date.now() + 120_000 }) // delete the entry at the first check
res.json({ captchaId: id, captcha: question })
```

### T-REM-9: no CSP (T-IMP-5, T-IMP-6, T-IMP-39, T-IMP-41)

**Principle:** Allow scripts and other content only from known sources. Start in report-only mode, correct the reported
places, then enforce the policy.

**Example (Express/Node):**

```js
app.use(helmet.contentSecurityPolicy({
  directives: {
    defaultSrc: ["'self'"],
    scriptSrc: ["'self'"],
    objectSrc: ["'none'"],
    baseUri: ["'self'"],
    frameAncestors: ["'self'"],
    upgradeInsecureRequests: null // only while the application runs over HTTP
  },
  reportOnly: true // remove after testing
}))
```

**Note on styles:** Angular applications may use inline styles. If a policy has no `style-src`, browsers fall back to
`default-src`; with `'self'` they then block inline styles. Look especially for style violations while testing with
`reportOnly`. helmet 5 and later adds its own defaults to this example, including a `style-src` that allows inline styles.
With `useDefaults: false`, an older helmet or another technology, the fallback applies. (This behaviour of helmet was not
tested.)

### T-REM-10: `Referrer-Policy` (T-IMP-9, T-IMP-37)

**Principle:** Send other sites at most the origin, never the full address.

**Example (Express/Node):** `app.use(helmet.referrerPolicy({ policy: 'strict-origin-when-cross-origin' }))`

### T-REM-11: other security headers (T-IMP-13 to T-IMP-16)

**Principle:** Forbid browsers to guess content types (`nosniff`), allow framing only by the own site, and switch off browser
features that the application does not use.

**Example (Express/Node):** `app.use(helmet())` sets `nosniff` and `X-Frame-Options: SAMEORIGIN`. It does not set
`Permissions-Policy`:

```js
app.use((req, res, next) => {
  res.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=()')
  next()
})
```

**Warning:** helmet() also enables a default Content-Security-Policy that may break the application; configure it together
with T-REM-9.

### T-REM-12: weak CSP (T-IMP-17 to T-IMP-19, T-IMP-35, T-IMP-36, T-IMP-40)

**Principle:** Allow inline scripts only with a nonce or hash instead of `'unsafe-inline'`. Remove `'unsafe-eval'` and broad
sources such as `*`, `https:` and `data:`. Set `object-src 'none'` and `base-uri 'self'`.

**Example (Express/Node):** set these directives in the policy of T-REM-9.

### T-REM-13: cookies (T-IMP-20 to T-IMP-23, T-IMP-30 to T-IMP-32)

**Principle:** Set `HttpOnly`, `Secure` and `SameSite`, and leave out `Domain`. `Secure` needs HTTPS.

**Example (Express/Node):** `res.cookie('sid', id, { httpOnly: true, secure: true, sameSite: 'lax' })`

### T-REM-14: server software and source map (T-IMP-24, T-IMP-25, T-IMP-38)

**Principle:** Do not name the server software in headers. Do not deploy source maps, or allow them only for developers.

**Example (Express/Node):** `app.disable('x-powered-by')`, and leave `.map` files out of the deployed folder.

### T-REM-15: directory listing (T-IMP-42, T-IMP-43)

**Principle:** Disable directory listing and move files that must not be public out of the web root.

**Example:** Do not use `serve-index` in Express; nginx `autoindex off`; Apache `Options -Indexes`.

### T-REM-16: weak password hashing (T-IMP-44)

**Principle:** Store passwords with a slow, salted algorithm; MD5 and SHA-1 are not suitable for passwords.

**Example:** bcrypt, scrypt or Argon2.

### T-REM-17: redirect allowlist (T-IMP-45)

**Principle:** Keep the list of allowed redirect destinations short and review it regularly; remove destinations that are
no longer needed, or link to external sites directly instead of through the redirect.

**Example:** Keep the allowlist in one reviewed configuration file, and compare the full destination exactly, not with a
prefix or substring match.

**Note:** GhostMap did not test whether the allowlist can be bypassed; that would require inventing values.

## 8. Notes for the "Limitations" section of the report

- **Source map:** GhostMap requests the source map address only once. A real source map would therefore have medium
  confidence (T-CONF-3) and the status `potential` (T-STAT-2), although its content was seen. A second request could
  confirm it; this is left out for now. *(decided by İdil, wording drafted by AI, reviewed by İdil)*

## 9. How the code reads the rules

Found by comparing the code with sections 1 to 8. These points are no new levels; they say how a rule is applied where its
text leaves room. *(drafted by AI, pending review)*

**Confidence**

1. A request that failed does not count. One answered and one failed request are "only one attempt" (T-CONF-3).
2. `/` and its canary count as the same page only if the status, the body hash and all headers that the checks read are equal.
3. A closing canary stands alone. If it appears in a result, it counts as one attempt (T-CONF-3).
4. Different status codes of the two opening canaries of an area count like different passes (T-CONF-4).
5. "Data partly missing" concerns only checks that read JSON fields. "All sensitive fields are empty" depends on the missing
   part (T-CONF-8), because a filled field may be among the missing ones.
6. If the run stopped before any canary was sent, the baseline was not checked either (T-CONF-11).

**Impact**

7. A header with an invalid value counts as missing (`nosniff`, frame protection, `Referrer-Policy`, `SameSite`). A
   `frame-ancestors` that allows any site counts as no frame protection.
8. An error page is a page whose answers all had status 400 or higher.
9. The CSP check does not tell `*` from `http:`, `https:` and `data:` for scripts. Such a result names both rules, for example
   T-IMP-17 and T-IMP-35; their level is the same.
10. The note "value type (real or hashed) not verified" is added to every finding with filled sensitive fields.
11. For T-IMP-10 the rationale adds "the response has no field with a sensitive name" if that check passed on the same path.

**Status and grouping**

12. `false_alarm` needs status 200 in every answered request.
13. Every CORS problem on a path with sensitive fields is listed there as a contribution, and also in its own finding. The cache
    rule is listed only as a contribution, and its remediation (T-REM-3) is added to the finding.
14. "The same error pages" (T-GRP-4) means the same path. If a version is found there, T-REM-6 is added to the finding.
15. Results without a problem keep the grouping of the check, but results with different confidence are never joined.
16. If impact and confidence are equal, the first path decides.
17. If access is denied with 500 but there is no finding "Verbose error handling", T-GRP-6 has nothing to contribute to. The
    case is then listed under "no impact rule".
