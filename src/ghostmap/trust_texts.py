"""Texts of the trust rules: impact levels with their reasons, and the remediation texts.

Copied from ``docs/trust-rules.md``, which is the source; a test compares both. Change the document first.
"""

from __future__ import annotations

# Rule ID -> (level, reason). T-IMP-12 and T-IMP-29 have no level: a combination and a definition.
IMPACT_RULES: dict[str, tuple[str, str]] = {
    "T-IMP-1": ("high", "Anyone can read the data."),
    "T-IMP-2": ("medium", "No data is exposed now, but the interface is built to return it."),
    "T-IMP-3": (
        "medium",
        "Anyone without a session can trigger it with an unknown `/rest` or `/api` path, and it shows "
        "the internal structure (file paths, framework).",
    ),
    "T-IMP-4": ("medium", "A script can read the answer from the same response."),
    "T-IMP-5": ("medium", "The main application page has no additional layer against XSS."),
    "T-IMP-6": ("low", "Error pages are not where users work."),
    "T-IMP-7": ("low", "Helps an attacker to choose, but is no weakness by itself."),
    "T-IMP-8": ("low", "As T-IMP-7."),
    "T-IMP-9": ("low", "The default of current browsers is safe."),
    "T-IMP-10": ("low", "Browsers do not send cookies to such endpoints cross-origin."),
    "T-IMP-11": ("low", "Needs another condition to do harm."),
    "T-IMP-12": (
        "",
        "Any website can read the data through the browser of a visitor, and the data can stay in a "
        "cache. CORS `*` matters most where only the visitor can reach the server (local network, "
        "localhost); otherwise an attacker can read the data directly.",
    ),
    "T-IMP-13": ("low", "Only matters together with content that a browser could misread."),
    "T-IMP-14": ("medium", "The page users work on can be shown inside another site (clickjacking)."),
    "T-IMP-15": ("low", "Less to click on there."),
    "T-IMP-16": ("low", "An additional restriction, not a protection by itself."),
    "T-IMP-17": ("medium", "The policy does not stop injected scripts, as if there were none (T-IMP-5)."),
    "T-IMP-18": ("low", "As T-IMP-6."),
    "T-IMP-19": ("low", "A gap in an existing policy."),
    "T-IMP-20": ("medium", "An injected script could read the session."),
    "T-IMP-21": ("low", "Some browsers, such as Chrome, use `Lax` by default; others do not."),
    "T-IMP-22": ("low", "Subdomains receive the cookie too."),
    "T-IMP-23": ("low", "Note in the rationale: \"target is served over HTTP\"."),
    "T-IMP-24": ("low", "As T-IMP-7."),
    "T-IMP-25": ("medium", "Shows the original source code."),
    "T-IMP-26": ("high", "Another site can read data of the logged-in user."),
    "T-IMP-27": ("low", "Browsers reject it; reported as a wrong configuration."),
    "T-IMP-28": ("none", "There is no problem to weigh."),
    "T-IMP-29": ("", "The value is masked, so only the name is left to recognise it."),
    "T-IMP-30": ("low", "Scripts can read it, but the name does not suggest a session."),
    "T-IMP-31": (
        "medium",
        "Set on purpose, so the default of browsers does not protect; the session is sent with "
        "cross-site requests.",
    ),
    "T-IMP-32": ("low", "As T-IMP-31, but without a session."),
    "T-IMP-33": ("low", "Sandboxed pages can read the response, but no cookies are sent."),
    "T-IMP-34": ("low", "Browsers reject the answer; reported as a wrong configuration."),
    "T-IMP-35": ("medium", "The same effect as `*` (T-IMP-17)."),
    "T-IMP-36": ("low", "As T-IMP-18."),
    "T-IMP-37": ("low", "The header switches the safe default off: full addresses go to other sites."),
    "T-IMP-38": ("low", "As T-IMP-24, with less detail."),
    "T-IMP-39": ("low", "Not the main application page (T-IMP-5)."),
    "T-IMP-40": ("low", "As T-IMP-19."),
    "T-IMP-41": ("", "A report-only policy is present but not enforced."),
}

# Rule ID -> principle (independent of a technology) and example (Express/Node), as Markdown.
REMEDIATIONS: dict[str, str] = {
    "T-REM-1": """\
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
```""",
    "T-REM-2": """\
**Principle:** Keep the answers to security questions on the server. Build the public configuration from an allow-list of
keys, so that a new key stays private until somebody releases it.

**Example (Express/Node):**

```js
const { name, logo } = config.get('application')
res.json({ config: { application: { name, logo } } })
```""",
    "T-REM-3": """\
**Principle:** Tell browsers and proxies not to store responses with sensitive data.

**Example (Express/Node):** `res.set('Cache-Control', 'no-store')`""",
    "T-REM-4": """\
**Principle:** Send no CORS header if no other site needs the API. Otherwise allow only known origins from a fixed list;
never `*`, `null` or the origin of the request without a check.

**Example (Express/Node):** `app.use(cors({ origin: ['https://shop.example'] }))`""",
    "T-REM-5": """\
**Principle:** Write error details only to the server log and send users a general message. Do not use development error
pages in production. Answer unknown paths with 404 and denied access with 403.

**Example (Express/Node):** replace the `errorhandler` package, which is meant for development, with your own handler:

```js
app.use((err, req, res, next) => {
  logger.error(err)
  res.status(err.status ?? 500).json({ error: 'Internal error' })
})
```""",
    "T-REM-6": """\
**Principle:** Error pages must not contain the name and version of the framework.

**Example (Express/Node):** the error handler of T-REM-5 solves this too.""",
    "T-REM-7": """\
**Principle:** Show the version of the application only to administrators, if users do not need it.

**Example (Express/Node):** `app.get('/rest/admin/application-version', requireAdmin, showVersion)`""",
    "T-REM-8": """\
**Principle:** Never send the answer to the client. Keep it on the server with the ID of the challenge, accept it only once
and let it expire.

**Example (Express/Node):**

```js
const id = crypto.randomUUID()
challenges.set(id, { answer, expires: Date.now() + 120_000 }) // delete the entry at the first check
res.json({ captchaId: id, captcha: question })
```""",
    "T-REM-9": """\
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
tested.)""",
    "T-REM-10": """\
**Principle:** Send other sites at most the origin, never the full address.

**Example (Express/Node):** `app.use(helmet.referrerPolicy({ policy: 'strict-origin-when-cross-origin' }))`""",
    "T-REM-11": """\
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
with T-REM-9.""",
    "T-REM-12": """\
**Principle:** Allow inline scripts only with a nonce or hash instead of `'unsafe-inline'`. Remove `'unsafe-eval'` and broad
sources such as `*`, `https:` and `data:`. Set `object-src 'none'` and `base-uri 'self'`.

**Example (Express/Node):** set these directives in the policy of T-REM-9.""",
    "T-REM-13": """\
**Principle:** Set `HttpOnly`, `Secure` and `SameSite`, and leave out `Domain`. `Secure` needs HTTPS.

**Example (Express/Node):** `res.cookie('sid', id, { httpOnly: true, secure: true, sameSite: 'lax' })`""",
    "T-REM-14": """\
**Principle:** Do not name the server software in headers. Do not deploy source maps, or allow them only for developers.

**Example (Express/Node):** `app.disable('x-powered-by')`, and leave `.map` files out of the deployed folder.""",
}
