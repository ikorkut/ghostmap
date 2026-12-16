# GhostMap

GhostMap maps the attack surface of a web application from its client-side JavaScript. It observes approved server
paths with a small number of GET requests and stores the results as tamper-evident evidence.

It is a learning project for the "Operation Phantom – Challenge 001" training challenge. The only allowed target is a
local OWASP Juice Shop at `http://127.0.0.1:3000`. Checks for security headers, CSP, cookies and CORS
exist; information disclosure checks, the trust engine and the report are not implemented yet.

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
```

`scan` sends only the requests in `policy/approved_probes.json`, plus the fixed requests described in the
[rules of engagement](docs/rules-of-engagement.md). Keep the head hash that it prints outside the evidence folder.

## Documentation

- [Rules of engagement](docs/rules-of-engagement.md)
- [Design decisions](docs/decisions.md)
- [Backlog](docs/backlog.md)
