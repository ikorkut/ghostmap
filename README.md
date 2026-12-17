# GhostMap

GhostMap maps the attack surface of a web application from its client-side JavaScript. It observes approved server
paths with a small number of GET requests and stores the results as tamper-evident evidence.

It is a learning project for the "Operation Phantom – Challenge 001" training challenge. The only allowed target is a
local OWASP Juice Shop at `http://127.0.0.1:3000`. GhostMap checks security headers, CSP, cookies, CORS and
information disclosure, rates every observation with documented [trust rules](docs/trust-rules.md), and writes a report
as JSON and as HTML in English and Turkish. Observations on the JavaScript code itself (D20) are not implemented yet.

## Installation

Install from `requirements.lock`. It contains the exact versions of all packages, including indirect dependencies and
test tools. It was created with Python 3.14.

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements.lock
.venv/bin/pip install --no-deps -e .
.venv/bin/pytest -q
```

## Usage

```sh
.venv/bin/ghostmap scan --name trial
.venv/bin/ghostmap verify evidence/raw/<date>-trial --expected-head <hash>
.venv/bin/ghostmap report evidence/raw/<date>-trial --expected-head <hash> --lang both
.venv/bin/ghostmap measure evidence/raw/<date>-trial --label development --expected-head <hash> [--naive]
```

`scan` sends only the requests in `policy/approved_probes.json`, plus the fixed requests described in the
[rules of engagement](docs/rules-of-engagement.md). Keep the head hash that it prints outside the evidence folder.

`report` sends nothing. It checks the evidence and writes `report.json`, `report.en.html` and `report.tr.html` to
`reports/<run>/`; an older report of the same run is replaced. `scan` does the same at its end. `--lang` is `en`, `tr` or `both`.

`measure` compares a run with the frozen reference list of Juice Shop challenges ([accuracy](docs/accuracy.md)).

## Documentation

- [Rules of engagement](docs/rules-of-engagement.md)
- [Design decisions](docs/decisions.md)
- [Backlog](docs/backlog.md)
