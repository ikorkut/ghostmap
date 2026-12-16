# Rules of Engagement

What GhostMap may send to the target, and what it may not. Background: D5–D8, D11 and D14–D17 in
[decisions.md](decisions.md).

- **Approved by:** İdil Korkut
- **Approval date:** 2026-12-16
- **Based on:** the JavaScript file manifest below

| File | SHA-256 |
|---|---|
| `http://127.0.0.1:3000/main.js` | `fb1826ca37a7dfe5427735856de50d55a038d728f2cf2441595b2cf40aa3f36c` |

**The manifest is not complete yet.** It holds the `main.js` saved during the research phase, the only
file the list was made from. Before the official run, only the collector and the extractor are run; İdil
then reviews the new candidates and approves the full manifest. Until then the prober refuses to probe.

The approval covers the requests listed here, for exactly these files. If any JavaScript file is changed,
added or removed, or the extractor finds a new candidate, a new approval is needed.

The same approval is stored for the tool in [policy/approved_probes.json](../policy/approved_probes.json)
(D16). A test checks that this document and that file agree. Requests that are not on the list are
recorded as `not_approved`; if the manifest differs, nothing is probed and the result is
"re-approval required".

## 1. Target and limits

| Rule | Value |
|---|---|
| Target | local OWASP Juice Shop, `http://127.0.0.1:3000` (`localhost:3000` is also accepted) |
| Methods | GET and HEAD only; HEAD is used only after a GET whose body was over the size limit |
| Request budget | 150 per run, enforced centrally; failed requests count too |
| Rate limit | at least 0.2 s between requests |
| Redirects | recorded, never followed automatically |
| Retries | never automatic in the HTTP client |
| Not allowed | payloads, fuzzing, guessed parameter values, login or password attempts |

The same budget also covers the requests outside the probe list: the collector (index page and
same-origin scripts, at most 25), 6 canary requests at the start, 3 canary requests at the end and 1
source map request (D6, D7, D8).

Each approved request is sent twice, in two separate passes. A third attempt is made only if the two
results differ or one of them failed. The largest possible total is 137 of 150 requests (D8).

Probing stops early on a 429 response or after 3 timeouts or connection errors in a row.

## 2. No session

Every request is sent without a session: no login, no `Authorization` header, no cookies. Cookies set by
a response are recorded with masked values and deleted before the next request, so GhostMap never
behaves like a logged-in user.

## 3. Network isolation

The official run is done while Kali's external network connection is switched off. This also blocks
possible outgoing connections of the target application itself (for example its web3 features).

## 4. Approved probe list (34)

† The code sends this request with runtime `params`. GhostMap omits them and invents no values. The report
shows: "probe differs from the code's request: runtime params omitted" (D15).

‡ Approved by hand, see section 5.

### Server API

| # | Request | Reason |
|---|---|---|
| 1 | `/api/Addresss` | Service base that the code calls directly with GET. |
| 2 | `/api/Cards` | Service base that the code calls directly with GET. |
| 3 | `/api/Challenges/` † | Constant path, called with GET in `find()`. |
| 4 | `/api/Challenges/?key=nftMintChallenge` ‡ | Reads the challenge list with a filter written in the code. |
| 5 | `/api/Deliverys` | Service base that the code calls directly with GET. |
| 6 | `/api/Feedbacks/` † | Constant path, called with GET; its POST is not used. |
| 7 | `/api/Hints/` | Constant path, called with GET in `getAll()`. |
| 8 | `/api/Products/` † | Constant path, called with GET. |
| 9 | `/api/Quantitys/` | Constant path, called with GET in `getAll()`. |
| 10 | `/api/Recycles/` † | Constant path, called with GET; its POST is not used. |
| 11 | `/api/SecurityQuestions/` † | Constant path, called with GET in `find()`. |
| 12 | `/rest/2fa/status` | Reads a status in `status()`. |
| 13 | `/rest/admin/application-configuration` | Reads the configuration in `getApplicationConfiguration()`. |
| 14 | `/rest/admin/application-version` | The name indicates that it reads the version. |
| 15 | `/rest/captcha/` | A real browser sends the same request; the effect is negligible. |
| 16 | `/rest/continue-code` | Reads a code from the response in `continueCode()`. |
| 17 | `/rest/continue-code-findIt` | Reads a code from the response in `continueCodeFindIt()`. |
| 18 | `/rest/continue-code-fixIt` | Constant path, called with GET. |
| 19 | `/rest/country-mapping` | Reads mapping data in `getCountryMapping()`. |
| 20 | `/rest/deluxe-membership` | GET reads the status in `deluxeStatus()`; its POST is not used. |
| 21 | `/rest/image-captcha/` | A real browser sends the same request; the effect is negligible. |
| 22 | `/rest/languages` | Constant path, called with GET. |
| 23 | `/rest/memories/` | Constant path, called with GET. |
| 24 | `/rest/order-history` | Service base that the code calls directly with GET. |
| 25 | `/rest/order-history/orders` | Constant path, called with GET. |
| 26 | `/rest/passkey/credentials` | Reads a list in `listCredentials()`. |
| 27 | `/rest/passkey/register-options` ‡ | A real browser sends the same request; the effect is negligible. |
| 28 | `/rest/tags` | Constant path, called with GET. |
| 29 | `/rest/user/authentication-details/` † | Constant path, called with GET in `find()`. |
| 30 | `/rest/wallet/balance` | GET reads the balance; its PUT is not used. |
| 31 | `/rest/web3/nftUnlocked` | The name indicates a status query. |

### Server pages

| # | Request | Reason |
|---|---|---|
| 32 | `/dataerasure` ‡ | GET only opens the form page. |
| 33 | `/profile` | The browser is sent to this page by the code. |
| 34 | `/redirect?to=https://github.com/juice-shop/juice-shop` | The only redirect variant that is probed (D11); the redirect is not followed. |

## 5. Approved by hand

These requests matched an action word (`needs_review`) and were approved individually
(`REVIEW_APPROVALS` in `src/ghostmap/probe_policy.py`).

| Request | Matched word | Reason for the approval |
|---|---|---|
| `/dataerasure` | erasure | GET only opens the form page; the erasure itself is a separate POST, and requests are sent without a session, so no user can be affected. |
| `/rest/passkey/register-options` | register | A real browser sends the same request; the effect is negligible. |
| `/api/Challenges/?key=nftMintChallenge` | mint | "mint" only appears in the query filter; the request reads the challenge list. |

## 6. Denylist

These paths are never probed. A manual approval does not override this list
(`PROBE_DENYLIST` in `src/ghostmap/probe_policy.py`).

| Path | Reason |
|---|---|
| `/rest/web3/nftMintListen` | The name suggests that it starts an operation with side effects, and it may make the server connect to an external network, which conflicts with the isolated-environment rule. |
| `/rest/saveLoginIp` | The name says that it writes data. |
| `/rest/repeat-notification` | It triggers an operation, and its information value is low. |
