# Research: extracting routes and API paths from Juice Shop JavaScript

Date: 2026-12-15 · Target: local Juice Shop at `http://127.0.0.1:3000` only.

> **Source note:** The code excerpts in this document are short quotations from the production
> build of [OWASP Juice Shop](https://github.com/juice-shop/juice-shop), which is licensed under the
> MIT License (`SPDX-License-Identifier: MIT`; Copyright (c) 2014-2026 Bjoern Kimminich &
> the OWASP Juice Shop contributors, as stated in the served `index.html`). They are
> reproduced here only to document extraction patterns. The downloaded files themselves
> (`research/js/`) are not part of this repository.

## 1. Collection

The requests were sent with GhostMap's own `GhostMapClient`, so the guard enforced GET only,
`127.0.0.1:3000` only, and a hard budget of 10 requests. **4 requests were used.** Everything
after that was offline analysis of the saved files (`research/js/`, gitignored).

| # | Request | Status | Size |
|---|---------|--------|------|
| 1 | `GET /` | 200 | 9,984 B |
| 2 | `GET /polyfills.js` | 200 | 34,585 B |
| 3 | `GET /scripts.js` | 200 | 20,700 B |
| 4 | `GET /main.js` | 200 | 1,274,343 B |

`index.html` contains three `<script src>` tags (`polyfills.js` and `main.js` as `type="module"`,
`scripts.js` with `defer`) and two inline scripts (cookie consent setup, a CSS media helper).
No inline script contains routes or API paths.

- `polyfills.js` (Zone.js) and `scripts.js` (cookieconsent library): **no** `/rest/` or `/api/` strings.
- `main.js` holds everything relevant. It is a Rolldown/Vite production build: minified
  identifiers, 6,659 lines, about 190 characters per line on average (not a single line).

### Files that `<script src>` does not reveal

`main.js` is an ES module that loads more code which a `<script src>`-only collector never sees:

- **Static module imports** (loaded immediately by the browser):
  `chunk-ChpS9ZCw.js`, `chunk-DBPdFzgj.js`, `chunk-DUxhVIAN.js`, `rolldown-runtime-BoHGiXSq.js`.
  The `environment` object that defines `hostServer` is not in `main.js`, so it is probably in one of these.
- **Lazy chunks** loaded with `import(...)` on demand (8 files):
  `about.component-IIqZi-j4.js`, `coding-challenge-page.component-BOWkjkOR.js`, `confetti-CBIxuiwe.js`,
  `faucet.module-CoXa6ab1.js`, `hacking-instructor-DbmTMcjp.js`, `recycle.component-JGiJ1XBA.js`,
  `wallet-web3.module-DwWXfKLX.js`, `web3-sandbox.module-DhjOzxRO.js`.

These 12 files were **not** downloaded, which kept the run within this task's limits. They may contain more API paths.
Fetching them would need at least 12 more requests. The file names contain content hashes,
so they change with every Juice Shop build.

### Source maps

None found. There is no `//# sourceMappingURL=` comment in any of the four files, and no
`SourceMap` / `X-SourceMap` response header. Not checked: whether `main.js.map` exists anyway
(that would need one more request).

## 2. How server API paths appear

Every string literal in `main.js` uses **backticks** (about 31,200 backticks, 293 `"` and 39 `'`).
A regex that only looks for `"..."` or `'...'` finds almost nothing.

API calls are written as Angular services built around `hostServer` (from the environment) in four patterns.

**Pattern A: service base URL in a field, then calls relative to it (most common, 25 `host=` assignments).**

```js
var Wi=(()=>{class e{http=p$1(iD);hostServer=L$.hostServer;host=this.hostServer+`/api/Products`;
  search(t){return this.http.get(`${this.hostServer}/rest/products/search?q=${t}`) ...
```

```js
var fo$1=(()=>{class e{http=p$1(iD);hostServer=L$.hostServer;host=this.hostServer+`/rest/products`;
  get(t){return this.http.get(`${this.host}/${t}/reviews`) ...
```

The full path is the **class's** `host` plus a suffix. The suffix alone does not identify the
endpoint: `/reviews`, `/orders`, `/submitKey`, `/credentials`, `/login-options` and others only
make sense once `this.host` is resolved for the class they are in.

**Pattern B: concatenation with `hostServer`.**

```js
login(e){return this.isLoggedIn.next(!0),this.http.post(this.hostServer+`/rest/user/login`,e) ...
```

```js
checkNftMinted(){return this.http.get(this.hostServer+`/api/Challenges/?key=nftMintChallenge`) ...
```

**Pattern C: template literal with `${this.hostServer}`** (and `${L$.hostServer}`, see the correction below).

```js
find(t){return this.http.get(`${this.hostServer}/rest/basket/${t}`).pipe(...)
```

Seen: `/rest/basket/${t}`, `/rest/basket/${t}/checkout`, `/rest/basket/${t}/coupon/${i}`,
`/rest/languages`, `/rest/products/search?q=${t}`, `/rest/tags`.
**None of these match a regex anchored on a quote followed by `/rest`**, because the literal starts with `${`.

**Pattern D: ID or value appended after the literal.**

```js
restoreProgress(e){return this.http.put(this.hostServer+`/rest/continue-code/apply/`+e,{}) ...
```

```js
findBy(t){return this.http.get(this.hostServer+`/rest/user/security-question?email=`+t) ...
```

**Server endpoints outside `/rest` and `/api`** (a `/rest|/api`-only regex misses them):

- `/file-upload`: `uploader=new Us({url:L$.hostServer+`/file-upload`, ...`
- `/profile`, `/dataerasure`: `window.location.replace(L$.hostServer+`/profile`)`
- `/redirect?to=...`: in `href` attributes as `./redirect?to=https://github.com/juice-shop/juice-shop`
- `/assets/i18n/` + language + `.json` (translation loader `prefix`/`suffix` config)
- `/socket.io` (socket.io client default path)

**HTTP method is visible** next to each call: `this.http.get(`, `.post(`, `.put(`, `.delete(`.
This matters because GhostMap may only probe with GET/HEAD; the method found in the code
tells us which observations are meaningful.

Rough inventory from `main.js` alone: 42 unique quoted `/rest|/api` literals, 6 template
literals with `${this.hostServer}`, 12 template literals with `${this.host}`, 12 suffixes
appended to `this.host`, and 5 non-`/rest|/api` server paths.

## 3. How Angular client routes appear

Routes are one array literal (`kN`) passed to `RouterModule.forRoot(kN,{useHash:!0})`.

```js
var kN=[{path:`administration`,component:og,canActivate:[ks$1]},{path:`accounting`,component:kf,canActivate:[Ms]},
```

```js
{path:`complain`,component:sg},{path:`order-summary`,component:Tf},{path:`order-history`,component:If},
```

```js
{path:`search`,component:Xs},{path:`hacking-instructor`,component:Xs},{path:`score-board`,component:eb},
```

```js
{path:`track-result/new`,component:Rc,data:{type:`new`}},{path:`2fa/enter`,component:lg},
{path:`privacy-security`,component:dg,children:[{path:`privacy-policy`, ...
```

```js
{path:`wallet-web3`,loadChildren:()=>L$1(null,null,function*(){return yield yN()})},
...,{path:`403`,component:cg},{path:`**`,component:Xs}];
```

Observations:

- `path:` with backticks gives 48 matches, including `''` (default), `**` (wildcard) and child routes.
- **`useHash: true`**: client routes live in the fragment (`/#/administration`). The server never
  sees them; they are **not** server paths and must not be probed as such.
- `canActivate:[...]` shows which routes have a client-side guard (e.g. `administration`, `accounting`).
- The same paths appear again in navigation calls: 24 times `router.navigate([`/...`])` and
  `routerLink` values such as `xT(`/address/edit/`,e.id)`.
- Lazy modules (`loadChildren`) can define more child routes inside the lazy chunks that were not downloaded.

## 4. Parametric routes

- **Client routes** use Angular `:name` segments: `address/edit/:addressId`,
  `coding-challenge/:challengeKey`, `conversation/:id`, `order-completion/:id`, `payment/:entity`.
- **API paths** have no `:name` syntax. The parameter is code, either a template placeholder
  (`/rest/basket/${t}`, `/rest/basket/${t}/coupon/${i}`) or concatenation (`/rest/continue-code/apply/`+e).
  The variable names are minified (`t`, `e`, `i`), so the parameter's meaning cannot be read from the name.
- **Custom matchers** (no `path` at all): `{matcher:MN$1,...}` matches URLs containing
  `#access_token=`, and `{matcher:TN,...}` builds its route name at runtime from character codes
  (`EN(25,184,174,...)+`sal`.toLowerCase()+...`). That route is **deliberately obfuscated**;
  no regex will find it.

Normalisation idea: `${...}` and a trailing `+identifier` become a placeholder segment (for example `{param}`),
and the result is flagged parametric so it is recorded but never probed (CLAUDE.md rule 5).

## 5. Regex patterns: what works, what is noisy

| Pattern | Result |
|---|---|
| `` [`"'](/(?:rest\|api)/[^`"'\s]*)[`"'] `` | Good precision for patterns B and D, but misses C (template literals starting with `${`) and all non-`/rest\|/api` endpoints. |
| `` `\$\{this\.(?:hostServer\|host)\}(/[^`]*)` `` | Catches pattern C. `${this.host}` results still need the class's base URL. |
| `` host=this\.hostServer\+`(/[^`]*)` `` then `` this\.host\+`(/[^`]*)` `` within the same class | Resolves pattern A. Needs a heuristic "class scope" (for example the text up to the next `class ` keyword), because minified code has no reliable markers. |
| `` hostServer\+`(/[^`]*)` `` | Catches `/file-upload`, `/profile`, `/dataerasure`. |
| `` \bpath:[`"']([^`"']*)[`"'] `` | Finds client routes, with false positives (below). |
| Any quoted string starting with `/` | 99 unique values: 42 API, 57 others, mostly client routes, plus noise. |

**False positives seen:**

- `path:`/engine.io`` and `t.path||`/socket.io``: socket.io/engine.io **library options**, not Angular routes.
- `` `/10` `` and `` `/2` ``: UI text (`"3/10"` character counter, `"1/2"` progress), not paths.
- `` `/` ``, `` `//` ``: URL-building helpers in libraries (`t.protocol+`//`+t.host`).
- `/assets/i18n/`: a prefix, not a complete path (the real request is `/assets/i18n/en.json`).
- `./chunk-*.js`, `./*.component-*.js`: module file names, which are collector input, not routes.
- Regex literals in code (`/[^a-z0-9_-]/gi`, `/\/$/`): not a problem for quote-anchored patterns,
  but a naive "anything between slashes" approach would catch them.
- Client routes that also appear with a leading slash in `navigate([`/search`])` look exactly like
  server paths. Only the context (router call or `path:` key, versus `http.get`) tells them apart.
- External URLs (`https://owasp-juice.shop`, `https://twitter.com/intent/tweet?text=`, …): out of scope
  and must be dropped before any probing.

**False negatives (no regex will catch them):**

- Paths built at runtime (the `TN` matcher, character-code obfuscation).
- Paths in the 12 module and lazy chunks that `<script src>` does not show.
- Paths whose base is a variable set in another class or file (`L$` environment).

## 6. Conclusions for the extractor design

1. Handle all three quote styles; in this build backticks are what matter.
2. Classify by **context**, not by shape alone: `http.<method>(` argument → server API,
   `path:` inside the routes array, or `navigate`/`routerLink` → client route,
   `window.location`/`href`/`uploader url` → server page.
3. Resolve `this.host` per class (pattern A); otherwise the 12 `this.host` suffixes and 12 `${this.host}` templates come out as bare fragments.
4. Record the HTTP method found in the code with each candidate.
5. Mark `${...}` and `+identifier` segments as parametric and never probe them.
6. Decide whether the collector should follow static `import`/`import()` module references (same-origin `.js` only, within budget).
7. Drop external URLs and library noise (`/socket.io`, `/engine.io`, UI fractions) with explicit, tested rules.

---

## Correction (2026-12-15)

**What was missed.** Section 2 described pattern C only as `` `${this.hostServer}/…` ``. The same
pattern is also written with the environment object directly, `` `${L$.hostServer}/…` ``. The research
regexes only looked for `${this.hostServer}` and `${this.host}`, so these calls were not listed:

```js
.http.post(`${L$.hostServer}/rest/2fa/verify`,{tmpToken:localStorage.getItem(`totp_tmp_token`),totpToken:t})
.http.get(`${L$.hostServer}/rest/2fa/status`)
.http.post(`${L$.hostServer}/rest/2fa/setup`,{password:t,setupToken:n,initialToken:i})
.http.post(`${L$.hostServer}/rest/2fa/disable`,{password:t})
```

**How it was found.** While planning the extractor, all first arguments of `this.http.<method>(`
calls in the saved `main.js` were counted by how they start (offline, no requests). Six started with a
backtick that was not `` `${this.`` ; printing them showed four `${L$.hostServer}` calls, one
external URL (`https://www.googleapis.com/oauth2/v1/userinfo?alt=json&access_token=`+e) and the
translation loader (`` `${this.config.prefix}${t}${this.config.suffix}${i}` ``).

**Other numbers from the same check.** `this.http` is called 94 times (get 50, post 26, put 12,
delete 5, patch 1). By first argument: `this.host…` 34, `` `${this.host}…` `` 25 (pattern A, 59 in
total), `this.hostServer+` 19, `` `${this.hostServer}…` `` 6, other template literals 6, a local
variable 4.

**Consequence.** The extractor treats any `X.hostServer` (not only `this.hostServer`) as the server
base, and reads arguments with a small expression reader (`jsscan.py`) instead of fixed regexes
(decision D9).
