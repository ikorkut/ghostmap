<p align="center">
  <img src="docs/assets/banner.en.svg" alt="GhostMap: from hidden routes to trusted findings" width="100%">
</p>

<p align="center">
  <b>English</b> · <a href="README.tr.md">Türkçe</a>
</p>

<p align="center">
  <i>A web security assessment tool that reports fewer things, and only the things it can prove.</i>
</p>

---

## 👻 Meet Boo

Most scanners shout. Boo whispers, and only when it is sure.

GhostMap reads a web application's own JavaScript, finds the routes nobody shows you, checks each one gently, and decides how much to trust every result before it writes it down. The goal is not *more* findings. The goal is findings you can **trust**.

> [!NOTE]
> GhostMap was built for **Operation Phantom, Challenge 001**. Its only target is a local copy of [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/) at `http://127.0.0.1:3000`. It refuses every other address.

## 🔥 The problem: a smoke detector that beeps at toast

Imagine a smoke detector that goes off every time you make toast. The first week, you run to the kitchen every time. By the second week, you take the battery out. Then one day there is a real fire.

A **naive scanner** works like that detector. It sends requests, sees something that *looks* like a problem, and reports it. It does not ask:

- *Is this really a problem here?* A missing HSTS header means nothing on a site served over plain HTTP, because browsers ignore HSTS there.
- *Is this the same problem again?* One missing security policy can show up on 30 pages as 30 alerts.
- *Is this page even real?* Many apps answer **every** unknown path with the same page. A naive scanner thinks it found 50 hidden files. It found the same page 50 times.

The result is a long list that people stop reading. **GhostMap's job is to be the detector you keep the battery in.**

<p align="center">
  <img src="docs/assets/comparison.en.svg" alt="A naive scanner reported 219 alerts, 72 of them false alarms. GhostMap reported 13 results: 11 findings and 2 potential findings, with no false alarms." width="100%">
</p>

On the same app, in the same official run, the naive scanner raised **219** alerts, and a human review disproved **72** of them; most of the others repeat one problem on many paths. GhostMap reported **13** results, and **none** of them was a false alarm. The naive scanners are *simulations* built from GhostMap's own observations, so the comparison is fair: same data, different judgement.

## 🗺️ How it works

<p align="center">
  <img src="docs/assets/pipeline.en.svg" alt="Seven steps: Collect, Extract, Probe, Check, Trust, Evidence, Report" width="100%">
</p>

| Step | What happens |
|---|---|
| **1. Collect** | Downloads the app's own JavaScript files, the same files your browser gets. |
| **2. Extract** | Reads the code (without ever running it) and finds routes, API paths and links. Each one gets a category and a confidence level. |
| **3. Probe** | Sends `GET` or `HEAD` requests, **only** to paths that a human approved beforehand. |
| **4. Check** | Looks at security headers, CSP, cookies, CORS, information disclosure and directory listings. |
| **5. Trust** | Decides what each result really is: a finding, a potential finding, a false alarm, a pass, or "not enough data". Duplicates become one finding with a list of places. |
| **6. Evidence** | Writes every observation into a hash-chained log. Change one line and verification fails. |
| **7. Report** | Writes a readable report in English and Turkish, plus language-neutral JSON. |

### "Canaries": catching pages that are not really there

Before probing, GhostMap asks for a few paths that cannot exist, such as random names. We call these **canaries**. If the app answers them with a normal-looking page, GhostMap remembers what that page looks like. Later, any "discovery" that looks the same is recognised as the app's default answer, not as a real hidden file. Canaries are asked again at the end, so GhostMap also notices if the app changed its behaviour during the scan.

## 🛡️ Trust: how GhostMap decides

Every result is judged on **two separate axes**:

- **Observation confidence:** how sure are we that we saw what we think we saw? A property that stays the same across repeated requests earns high confidence.
- **Impact:** if it is real, how much does it matter *in this context*?

Then each result gets one status:

| Status | Meaning |
|---|---|
| **Finding** | Proven by the evidence. |
| **Potential** | Something real was seen, but the tool cannot prove it is a problem. A human decides. |
| **False alarm** | Looked like a problem, but the evidence disproves it. GhostMap shows these so you can see what it filtered out. |
| **Pass** | Checked, and fine. |
| **Inconclusive** | Not enough stable data to decide. |
| **Not applicable** | The check does not apply here. |

Two principles guide the rules:

1. **Confidence comes from stability.** If a property changes between requests, GhostMap does not trust it.
2. **Missing data can hide a problem, but it cannot erase one.** A failed request never turns a seen problem into a pass.

The full rule set, with who decided each rule, is in [`docs/trust-rules.md`](docs/trust-rules.md).

> [!TIP]
> **Why "potential" is a feature, not a weakness.** GhostMap saw that password values in an API response *look like* MD5 hashes. A 32-character hex string cannot prove MD5 on its own, so GhostMap said "potential". A human then checked and confirmed it. The tool did not over-claim, and the human had a clear lead to follow.

## 🔒 Safety first

GhostMap is built to be safe to run, even by accident. These rules are in the code and are covered by tests:

- **One target only:** `127.0.0.1:3000` and `localhost:3000`. Tricks such as `127.1`, `[::1]`, `user@host` or redirects to other hosts are rejected.
- **Read-only:** only `GET` and `HEAD`. No payloads, no login attempts, no password guessing.
- **Approved paths only:** every probe must be on a list that a human approved, and the list is tied to SHA-256 hashes of the JavaScript it came from.
- **Polite:** a request budget (150), a pause between requests, timeouts, a response size limit, no automatic redirect following.
- **Hidden values stay hidden:** sensitive values are blacked out (`████████`), but GhostMap still shows *that* they are there and what *shape* they have (for example, "email" or "MD5-like hash"). Values and their lengths are never stored.
- **Files are named, never opened:** in a directory listing, GhostMap shows file names and flags the ones that look sensitive. It never downloads them.

The full rules of engagement are in [`docs/rules-of-engagement.md`](docs/rules-of-engagement.md).

## 🚀 Quick start

```bash
# 1. Start Juice Shop 20.5.0, reachable only from this machine
#    (the image the reference list and the official run used, pinned by its digest)
docker run -d --name juice-shop -p 127.0.0.1:3000:3000 \
  bkimminich/juice-shop@sha256:4ad6595d7d2163136f8e54aaf6a38dea37aa1d470f46cd4da1160e659f6ccccd

# 2. Install GhostMap (Python 3.11 or newer; the lock file was made with Python 3.14)
python3 -m venv .venv
.venv/bin/pip install -r requirements.lock
.venv/bin/pip install --no-deps -e .
.venv/bin/pytest -q

# 3. Scan, verify and report
.venv/bin/ghostmap scan --name trial          # prints "Evidence:" and "Head hash:"
.venv/bin/ghostmap verify evidence/raw/<date>-trial --expected-head <head hash>
.venv/bin/ghostmap report evidence/raw/<date>-trial --expected-head <head hash> --lang both

# Optional: measure against the frozen reference list, with the simulated naive scanners
.venv/bin/ghostmap measure evidence/raw/<date>-trial --label development --expected-head <head hash> --naive
```

Keep the head hash that `scan` prints outside the evidence folder: `verify` needs it to notice a rewritten chain. `scan`
already writes the reports at its end; `report` rebuilds them from the sealed evidence and sends nothing. `--lang` is
`en`, `tr` or `both`.

The reports appear in `reports/<run>/`: `report.en.html`, `report.tr.html` and `report.json`.

**Juice Shop image of the official run:** version 20.5.0, revision `9fdb1f8`, image ID
`sha256:e8d7ef6672b46f8df3b8f559ec79600f2c2fa29d5b1f20d131f7737356ca907f`, repository digest
`bkimminich/juice-shop@sha256:4ad6595d7d2163136f8e54aaf6a38dea37aa1d470f46cd4da1160e659f6ccccd` (from `docker image inspect`).

### Environment of the official run

The official run was made in a Kali Linux VM whose network adapter was **bridged** to the home network, so that it could
be reached over SSH. The challenge guide advises against a bridged network; this is a deviation, and it is stated here
and in the report's run conditions. What limited the risk: Juice Shop was published only on `127.0.0.1:3000`
(`-p 127.0.0.1:3000:3000`), and it was verified during setup on 2026-12-15, and again on 2026-12-18, that the host machine's
browser could not reach it; the official run was made with the default routes removed (`--official` refuses to start while one exists).

## 🔍 Verify it yourself

The official run's sealed evidence and reports are in the repository, in [`evidence/official/`](evidence/official/).
Checking them sends no request:

```bash
.venv/bin/ghostmap verify evidence/official/2026-12-18-official \
  --expected-head 4864738c40051236c2e775f973fd3d78448a8c2ffa5f5ac57283767855a4902b
# Result: valid, Records: 485

# Rebuild the reports from the same evidence (written to reports/2026-12-18-official/)
.venv/bin/ghostmap report evidence/official/2026-12-18-official --lang both
```

The head hash is also in [`evidence/heads/2026-12-18-official.json`](evidence/heads/2026-12-18-official.json), committed
in `09559ca` on the day of the run. The committed reports are in
[`evidence/official/reports/2026-12-18-official/`](evidence/official/reports/2026-12-18-official/).

## 📏 How accurate is it?

GhostMap was measured against a **frozen reference list** of Juice Shop's 118 challenges (`docs/accuracy/reference.json`, SHA-256 `dc5e57e0…abd4`). The list was written and hashed **before** the measurement, and it is never changed to make the numbers look better. The detection code never reads it.

**"Seen" is not the same as "proven".** Think of a home security check:

- **Found in the inventory:** *"There is a door in the back garden."* GhostMap saw that the path exists and added it to its map, but raised no finding. Useful, because maybe nobody knew the door was there.
- **First step:** *"Here is the path that leads to the door."* For example, the `/ftp/` listing shows the name of a backup file. Solving the challenge means downloading it, and GhostMap never opens files.
- **Found:** *"The back door is unlocked."* GhostMap not only found the place, it raised a finding that shows the weakness.

Keeping these apart matters: a tool that counts every door as an unlocked door makes its numbers look better than they are. That is also why finding `security.txt` counts as *inventory*, not as *found*: having a security policy is good practice, not a weakness.

Most challenges need actions GhostMap deliberately does not take, such as logging in or sending payloads, so they are marked *out of scope*. In the official run (`2026-12-18-official`, with the internet route removed):

| Result | Count |
|---|---|
| In-scope challenges uncovered | **8 of 9** |
| Found as a finding | 1 |
| Found in the route inventory (path answered, no finding needed) | 6 |
| First step shown (includes out-of-scope challenges) | 8 |
| Missed | 1 (Blockchain Hype: its route is built at runtime with arithmetic, and GhostMap never runs the target's code) |

GhostMap also reported **10 real weaknesses that are not on the list**, each confirmed by a human verdict: for example, security answers in a public configuration endpoint, password values that look like MD5 hashes, and a redirect allowlist that still accepts external destinations.

**Honesty notes.** Six of the "first steps" come from a single observation, the `/ftp/` directory listing. One rule (D11, redirect variants) was changed after a development measurement; the reference list was not. Both notes are printed in every measured report. Details: [`docs/accuracy.md`](docs/accuracy.md).

## 🚧 Limitations

- GhostMap only sees what an **anonymous visitor** can reach. Anything behind a login is out of its view.
- It reads JavaScript **statically**. Routes built at runtime, or hidden on purpose, can be missed.
- It never invents values. If a test needs a made-up input, GhostMap does not run it.
- Its naive scanners are honest **simulations**, not real third-party tools.
- GhostMap does not yet look for risky patterns inside the JavaScript itself, such as tokens kept in localStorage ([backlog](docs/backlog.md)).

## 📚 Project documents

| Document | What is inside |
|---|---|
| [`docs/GhostMap-technical-report.en.pdf`](docs/GhostMap-technical-report.en.pdf) | The technical report (PDF, English) |
| [`docs/GhostMap-technical-report.tr.pdf`](docs/GhostMap-technical-report.tr.pdf) | The technical report (PDF, Turkish) |
| [`docs/decisions.md`](docs/decisions.md) | Every design decision, with the reason |
| [`docs/trust-rules.md`](docs/trust-rules.md) | The trust rules and who decided them |
| [`docs/rules-of-engagement.md`](docs/rules-of-engagement.md) | What GhostMap may and may not do |
| [`docs/accuracy.md`](docs/accuracy.md) | How accuracy is measured |
| [`docs/backlog.md`](docs/backlog.md) | What is planned or deferred, and why |
| [`docs/requirements-matrix.md`](docs/requirements-matrix.md) | The guide's requirements R1–R6 and where GhostMap meets them |
| [`docs/evidence/test-output.txt`](docs/evidence/test-output.txt) | Recorded test run, and the tests for the four required cases |
| [`AI_USAGE.md`](AI_USAGE.md) | How AI assistants were used |
| [`CONTRIBUTORS.md`](CONTRIBUTORS.md) | Who did what |

## 🤖 About AI use

GhostMap was built by İdil Korkut with the help of AI assistants. The design decisions, the trust levels and the final review are hers; AI helped draft code, tests and text. Every rule shows who decided it. The full account is in [`AI_USAGE.md`](AI_USAGE.md).

## 📖 Sources and credits

**Python libraries.** Pinned in `pyproject.toml`; the full list with indirect dependencies is in `requirements.lock`.

| Library | Used for | License |
|---|---|---|
| [httpx](https://www.python-httpx.org/) 0.28.1 | the HTTP client | BSD-3-Clause |
| [pydantic](https://docs.pydantic.dev/) 2.13.5 | the data model | MIT |
| [Typer](https://typer.tiangolo.com/) 0.29.3 | the command line | MIT |
| [Jinja2](https://jinja.palletsprojects.com/) 3.1.6 | the HTML reports | BSD-3-Clause |
| [pytest](https://pytest.org/) 9.1.1 | tests | MIT |
| [respx](https://lundberg.github.io/respx/) 0.23.1 | mocked HTTP in tests | BSD-3-Clause |

**Target.** [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) 20.5.0 by Björn Kimminich and the OWASP Juice
Shop contributors, MIT License. GhostMap ships no Juice Shop code; the short excerpts in `research/js-analysis.md` keep
their attribution.

**Standards behind the checks.**

- [RFC 9116](https://www.rfc-editor.org/rfc/rfc9116): `security.txt`
- [RFC 9309](https://www.rfc-editor.org/rfc/rfc9309): Robots Exclusion Protocol (`robots.txt`)
- [RFC 8615](https://www.rfc-editor.org/rfc/rfc8615): well-known URIs (`/.well-known/`)
- [OASIS CSAF 2.0](https://docs.oasis-open.org/csaf/csaf/v2.0/csaf-v2.0.html): provider metadata
- [W3C Content Security Policy Level 3](https://www.w3.org/TR/CSP3/)
- [RFC 6797](https://www.rfc-editor.org/rfc/rfc6797): HTTP Strict Transport Security (HSTS)
- [RFC 6265](https://www.rfc-editor.org/rfc/rfc6265): HTTP cookies
- [RFC 7034](https://www.rfc-editor.org/rfc/rfc7034): `X-Frame-Options`
- [WHATWG Fetch](https://fetch.spec.whatwg.org/): CORS and `X-Content-Type-Options`
- [W3C Referrer Policy](https://www.w3.org/TR/referrer-policy/)
- [W3C Permissions Policy](https://www.w3.org/TR/permissions-policy/)

**AI assistance.** Claude (Anthropic); see [About AI use](#-about-ai-use) and [`AI_USAGE.md`](AI_USAGE.md).

## ⚖️ Ethics

Use GhostMap only on systems you own or are explicitly allowed to test. It was built for a local training target, and its scope guard exists to keep it there.

## 📄 License

GhostMap is released under the [MIT License](LICENSE). The short excerpts from OWASP Juice Shop in
[`research/js-analysis.md`](research/js-analysis.md) keep their own MIT attribution.

<p align="center">
  <sub>Made with care. Boo says hi. 👻</sub>
</p>
