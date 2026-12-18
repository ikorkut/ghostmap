"""The parts of the trust rules that are the same in every language (D24).

Copied from ``docs/trust-rules.md``, which is the source; a test compares both. Change the document first.
The sentences are in ``i18n/``: a translation can never change a level.
"""

from __future__ import annotations

# T-IMP-12 (combination), T-IMP-29 (definition) and T-IMP-41 (counts as another rule) have no level of their own.
IMPACT_LEVELS: dict[str, str] = {
    "T-IMP-1": "high",
    "T-IMP-2": "medium",
    "T-IMP-3": "medium",
    "T-IMP-4": "medium",
    "T-IMP-5": "medium",
    "T-IMP-6": "low",
    "T-IMP-7": "low",
    "T-IMP-8": "low",
    "T-IMP-9": "low",
    "T-IMP-10": "low",
    "T-IMP-11": "low",
    "T-IMP-13": "low",
    "T-IMP-14": "medium",
    "T-IMP-15": "low",
    "T-IMP-16": "low",
    "T-IMP-17": "medium",
    "T-IMP-18": "low",
    "T-IMP-19": "low",
    "T-IMP-20": "medium",
    "T-IMP-21": "low",
    "T-IMP-22": "low",
    "T-IMP-23": "low",
    "T-IMP-24": "low",
    "T-IMP-25": "medium",
    "T-IMP-26": "high",
    "T-IMP-27": "low",
    "T-IMP-28": "none",
    "T-IMP-30": "low",
    "T-IMP-31": "medium",
    "T-IMP-32": "low",
    "T-IMP-33": "low",
    "T-IMP-34": "low",
    "T-IMP-35": "medium",
    "T-IMP-36": "low",
    "T-IMP-37": "low",
    "T-IMP-38": "low",
    "T-IMP-39": "low",
    "T-IMP-40": "low",
    "T-IMP-42": "medium",
    "T-IMP-43": "high",
    "T-IMP-44": "medium",
    "T-IMP-45": "low",
}

# "As T-IMP-7." in the document: the same reason as that rule.
SAME_REASON: dict[str, str] = {
    "T-IMP-8": "T-IMP-7",
    "T-IMP-18": "T-IMP-6",
    "T-IMP-24": "T-IMP-7",
    "T-IMP-36": "T-IMP-18",
    "T-IMP-40": "T-IMP-19",
}

# Parts of each remediation text, in the order in which they are shown. "code" is in CODE_EXAMPLES.
REMEDIATION_PARTS: dict[str, tuple[str, ...]] = {
    "T-REM-1": ("principle", "code"),
    "T-REM-2": ("principle", "code"),
    "T-REM-3": ("principle", "example"),
    "T-REM-4": ("principle", "example"),
    "T-REM-5": ("principle", "example", "code"),
    "T-REM-6": ("principle", "example"),
    "T-REM-7": ("principle", "example"),
    "T-REM-8": ("principle", "code"),
    "T-REM-9": ("principle", "code", "note"),
    "T-REM-10": ("principle", "example"),
    "T-REM-11": ("principle", "example", "code", "warning"),
    "T-REM-12": ("principle", "example"),
    "T-REM-13": ("principle", "example"),
    "T-REM-14": ("principle", "example"),
    "T-REM-15": ("principle", "example_general"),  # "example_general": not only for Express/Node
    "T-REM-16": ("principle", "example_general"),
    "T-REM-17": ("principle", "example_general", "limit"),  # "limit": what GhostMap did not test
}

# Express/Node. Code is not translated.
CODE_EXAMPLES: dict[str, str] = {
    "T-REM-1": """\
app.get('/rest/memories', requireLogin, async (req, res) => {
  const memories = await Memory.findAll({
    include: [{ model: User, attributes: ['id', 'username', 'profileImage'] }]
  })
  res.set('Cache-Control', 'no-store').json({ status: 'success', data: memories })
})""",
    "T-REM-2": """\
const { name, logo } = config.get('application')
res.json({ config: { application: { name, logo } } })""",
    "T-REM-5": """\
app.use((err, req, res, next) => {
  logger.error(err)
  res.status(err.status ?? 500).json({ error: 'Internal error' })
})""",
    "T-REM-8": """\
const id = crypto.randomUUID()
challenges.set(id, { answer, expires: Date.now() + 120_000 }) // delete the entry at the first check
res.json({ captchaId: id, captcha: question })""",
    "T-REM-9": """\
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
}))""",
    "T-REM-11": """\
app.use((req, res, next) => {
  res.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=()')
  next()
})""",
}
