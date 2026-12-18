# Rules of Engagement

What GhostMap may send to the target, and what it may not. Background: D5–D8, D11 and D14–D19 in
[decisions.md](decisions.md).

- **Approved by:** İdil Korkut
- **Approval date:** 2026-12-17
- **History:** first approval 2026-12-16 (34 requests); requests 35 and 36 added 2026-12-17; requests 37–43 added
  2026-12-17 after the change of D11 (see below); standard paths 44–47 added 2026-12-17 (section 7).
- **Based on:** the JavaScript file manifest below

| File | SHA-256 |
|---|---|
| `http://127.0.0.1:3000/about.component-IIqZi-j4.js` | `729bcc56409945b2bfc604f03e0d16a74e637ed5a2943b193f856dcddfd60264` |
| `http://127.0.0.1:3000/chunk-ChpS9ZCw.js` | `4d4949fe2a7984a0644c5005c0ff66f017dbcc10c2c7354c22edeba70b281c88` |
| `http://127.0.0.1:3000/chunk-DBPdFzgj.js` | `97f1c69840855dfd1497f72d325d97f1c93caf45ed10ee0599c2967757a8b8aa` |
| `http://127.0.0.1:3000/chunk-DLd71CGW.js` | `1ac6ae38c5973c6d41999534cc3cdf38bb227bdf06dfd0c6d6c2ca8587372b8d` |
| `http://127.0.0.1:3000/chunk-DUxhVIAN.js` | `4546571781a8d7bd092564e662b344ba04bd1cd441066d43c56b45dcf9876b11` |
| `http://127.0.0.1:3000/chunk-LgKEbQmx.js` | `141d3aef8fbb7b3bf594bea40210df8491bbdf97c399a33c7b27dcb978247cad` |
| `http://127.0.0.1:3000/chunk-efcD3uPo.js` | `ebae935f2baeb979266199427c631c063681ed14ee0f4816fd2fbd3c26740026` |
| `http://127.0.0.1:3000/coding-challenge-page.component-BOWkjkOR.js` | `ab22879bcceba403f1cdbc94bad698e6d1e357dee85d9d12a3972eb60a68a57b` |
| `http://127.0.0.1:3000/confetti-CBIxuiwe.js` | `b5b2c663c63a35de3bc67a2a42effb3e5b61cf79474ef9d6d5f1066ae8f9b3c3` |
| `http://127.0.0.1:3000/faucet.module-CoXa6ab1.js` | `c8775c70bf0bf9d80a02fd0be92be92c8ceb82e9e2c4c27fd7e30020f85a5453` |
| `http://127.0.0.1:3000/hacking-instructor-DbmTMcjp.js` | `30be8a68d3535fac52e44e019696108ad9304cb8584969dd7a4c4aa0b3e6b6ea` |
| `http://127.0.0.1:3000/main.js` | `fb1826ca37a7dfe5427735856de50d55a038d728f2cf2441595b2cf40aa3f36c` |
| `http://127.0.0.1:3000/polyfills.js` | `15c6f58707b9b19116fde3a3f6a0ce9cf83427d64a91e95cb91fe1056c3da616` |
| `http://127.0.0.1:3000/recycle.component-JGiJ1XBA.js` | `b24284cecb366d7ec1875c7b05fe9d6d8df07baa76d67b61f5859d054f5de457` |
| `http://127.0.0.1:3000/rolldown-runtime-BoHGiXSq.js` | `68e9792c539bcfd8cb3a9516d0b216cfa70fcbd0fc02738f58ee7196f91e29fb` |
| `http://127.0.0.1:3000/scripts.js` | `f9a518486ced55510682d2a2b5896b6a1d2cb9566c46291994180863810d894b` |
| `http://127.0.0.1:3000/wallet-web3.module-DwWXfKLX.js` | `7b256f9f0d7574af03876b40a80d3eb5a630e885d52f2963207614c6cec57b91` |
| `http://127.0.0.1:3000/web3-sandbox.module-DhjOzxRO.js` | `76b506c4b5f51cf7489f03b6b76bf65b4f099e5b12609fb21a5b0089b0d75a6b` |

Manifest approved against the currently installed Juice Shop image; if the organiser's official version
differs, the manifest and probe list must be re-approved. Installed image: `bkimminich/juice-shop`, version
20.5.0, digest `sha256:4ad6595d7d2163136f8e54aaf6a38dea37aa1d470f46cd4da1160e659f6ccccd`.

The files were collected on 2026-12-16 in a run of only the collector and the extractor (19 GET requests, no
probing). The files other than `main.js` contain one more probe-eligible candidate,
`/assets/public/images/hackingInstructor.png`. İdil did not approve it; it is recorded as `not_approved`.

**2026-12-17, relative links (D30).** The new extractor rule `H_href_relative` finds two more probe-eligible candidates in
the same files, without any request. İdil approved `/ftp/legal.md` (`about.component`, offset 85644): a terms of use
document that the application links publicly in its interface, and the starting point of the parent-folder rule.
She did not approve `/assets/public/images/deluxe/blankBoxes.png` (`main.js`, offset 1150151): a static image with low
information value, in line with `hackingInstructor.png`; it is recorded as `not_approved`. The file manifest is
unchanged.

**2026-12-17, parent folder (D30).** A folder is derived only from an approved file, so only `/ftp/` is derived. İdil
approved it: the parent folder of the approved `/ftp/legal.md`, needed for the directory listing check (step 4(a)). The
files in it are never requested (D29).

**2026-12-17, redirect variants (D11 changed, B).** Every `/redirect?to=` variant whose `to` value is written in the
code may now be probed. İdil approved requests 37–43 (`main.js`, offsets in the table). The `to` value is never chosen
by GhostMap, the redirect is never followed, and no request is sent to the hosts named in `to`. Requesting a
crypto-currency address marks a challenge as solved in Juice Shop's own score board; this changes no user data.
*Corrected 2026-12-18 (D38):* A container restart does not reset Juice Shop's score board. The official run therefore
started with challenges already solved by earlier development runs (evidence: the first `/rest/continue-code` response
matches trial-4's response after its redirect requests). Findings and accuracy results do not depend on score board
state. To start from a clean state in future runs, recreate the container (`docker rm`, then `docker run`) instead of
restarting it. The file manifest is unchanged.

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
results differ or one of them failed. With 47 approved requests (43 from the code, 4 standard paths), both passes
need at most 25 + 6 + 1 + 2 × 47 + 3 = 129 of 150 requests. Third attempts come after both passes and use what is
left (at most 21); the 3 closing canaries are always kept back. If more than 21 third attempts were needed, the run
would stop as incomplete (D8).

Probing stops early on a 429 response or after 3 timeouts or connection errors in a row.

## 2. No session

Every request is sent without a session: no login, no `Authorization` header, no cookies. Cookies set by
a response are recorded with masked values and deleted before the next request, so GhostMap never
behaves like a logged-in user.

## 3. Network isolation

The official run is done while Kali's external network connection is switched off. This also blocks
possible outgoing connections of the target application itself (for example its web3 features).
`ghostmap scan --official` refuses to start if there is a route to the internet or the git tree is not clean (D19).

For the official run, the final evidence head hash is also shared outside the repository (in the submission
message to the organiser and in the PDF report) as an external anchor.

## 4. Approved probe list (43)

† The code sends this request with runtime `params`. GhostMap omits them and invents no values. The report
shows: "probe differs from the code's request: runtime params omitted" (D15).

‡ Approved by hand, see section 5.

### Server API

| # | Request | Reason |
|---|---|---|
| 1 | `/api/Addresss` | Service base that the code calls directly with GET. |
| 2 | `/api/Cards` | Service base that the code calls directly with GET. |
| 3 | `/api/Challenges/` | Constant path, called with GET in `find()`. |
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
| 34 | `/redirect?to=https://github.com/juice-shop/juice-shop` | A redirect variant written in the code (D11, B); the redirect is not followed. |
| 35 | `/ftp/legal.md` | Terms of use document that the application links publicly in its interface; starting point of the parent-folder rule (D30). |
| 36 | `/ftp/` | Parent folder of the approved /ftp/legal.md (D30); needed for the directory listing check; files in it are never requested (D29). |
| 37 | `/redirect?to=https://blockchain.info/address/1AbKfgvw9psQ41NbLi8kufDQTezwG8DRZm` | A redirect variant written in the code (D11, B), main.js offset 1086613; the redirect is not followed. |
| 38 | `/redirect?to=https://explorer.dash.org/address/Xr556RzuwX6hg5EGpkybbv5RanJoZN17kW` | A redirect variant written in the code (D11, B), main.js offset 1086869; the redirect is not followed. |
| 39 | `/redirect?to=https://etherscan.io/address/0x0f933ab9fcaaa782d0279c300d73750e1311eae6` | A redirect variant written in the code (D11, B), main.js offset 1087128; the redirect is not followed. |
| 40 | `/redirect?to=http://shop.spreadshirt.com/juiceshop` | A redirect variant written in the code (D11, B), main.js offset 1089242; the redirect is not followed. |
| 41 | `/redirect?to=http://shop.spreadshirt.de/juiceshop` | A redirect variant written in the code (D11, B), main.js offset 1089335; the redirect is not followed. |
| 42 | `/redirect?to=https://www.stickeryou.com/products/owasp-juice-shop/794` | A redirect variant written in the code (D11, B), main.js offset 1089397; the redirect is not followed. |
| 43 | `/redirect?to=http://leanpub.com/juice-shop` | A redirect variant written in the code (D11, B), main.js offset 1089514; the redirect is not followed. |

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

## 7. Standard paths (not from the JavaScript)

These paths are not in the client code; they come from published standards and conventions (D36). They are approved in
their own list (`standard_requests` in [policy/approved_probes.json](../policy/approved_probes.json)), which is not tied
to the JavaScript manifest.

| # | Request | Source | Reason |
|---|---|---|---|
| 44 | `/.well-known/security.txt` | RFC 9116 | Contact and policy for security reports (RFC 9116; RFC 8615 for /.well-known/). |
| 45 | `/.well-known/csaf/provider-metadata.json` | CSAF 2.0 | Where a provider publishes its security advisories (CSAF 2.0, section 7.1.1; RFC 8615). |
| 46 | `/metrics` | Prometheus | Usual address of Prometheus metrics (exposition format convention). |
| 47 | `/robots.txt` | RFC 9309 | Crawler rules (RFC 9309); the paths in it go into the inventory only. |

Paths named in robots.txt go into the inventory only and are never requested. This list is fixed in
`src/ghostmap/standard_paths.py` and grows only with İdil's approval.
