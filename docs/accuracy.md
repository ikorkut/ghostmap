# Accuracy measurement

How well does GhostMap find what passive observation can find? This document explains the method. The results will be
added here after the measurement (backlog item 2).

## Reference list

[`accuracy/reference.json`](accuracy/reference.json) ([readable version](accuracy/reference.md)) lists every challenge of
the installed Juice Shop 20.5.0 (118) with one decision: in scope or out of scope, with reason codes. İdil approved it line by line
on 2026-12-17. Since then it is frozen:

- SHA-256 of its canonical JSON: `dc5e57e09438faf2282e267550b27bb3f74b2ea7471295b38403c18783a4abd4`
- `ghostmap.accuracy.reference` refuses a changed list, and a test checks the value. A change needs a new decision by İdil.

The list was made from Juice Shop's own files, copied from the local container without network access. The source code was used
only to check how a challenge is solved, never for a rule in GhostMap. The copied files are not in the repository, only their
hashes. The draft script that produced the list is kept locally and not committed.

GhostMap's detection code never reads the reference list or any Juice Shop file; only `ghostmap measure` uses the list (D27).

**In scope** means: the challenge can be solved, or its weakness shown, with unauthenticated GET or HEAD requests, without a
payload, and every path comes from the application's client code or from a fixed list of standard paths. That list is made from
standards, not from Juice Shop (for example RFC 9116 `security.txt`, RFC 8615 `/.well-known/`, the Prometheus `/metrics`
convention); each path names its source, and the paths need approval under the rules of engagement. A path that is only in a
server response is a new path and needs the same approval.

**Reason codes** for out of scope: `needs_session`, `needs_write_method`, `needs_payload`, `needs_active_attack`,
`needs_guessed_value` (GhostMap never invents values or paths), `needs_other_tool`, `needs_human_analysis`,
`needs_outside_source`, and `disabled_here`: 18 challenges that are disabled when Juice Shop runs in Docker. İdil checked these on
the Score Board on 2026-12-17. They are not counted.

## Results

- `found`: a finding or a potential finding shows the challenge's weakness.
- `found_in_inventory`: the attack surface shows it, but no finding is raised. Shown separately from `found`. D20 rule (c) (routes
  protected only on the client) may later turn some of these into potential findings.
- `found_first_step`: GhostMap shows a precondition, not the whole challenge. Neither found nor missed; shown separately.
- `missed`, with a reason. A: out of scope by design; no module is added, the report's Limitations explain it. B: in scope but
  missed, with a general fix that would also work for other applications.
- `not_on_list`: a finding without a challenge. İdil decides for each one whether it is a real weakness or a false alarm.

## Runs

- `trial-2`: development measurement. Its results were known before the list was frozen.
- The official run: the main numbers. It is the first run measured with the frozen list.
- If checks are added later, the results before and after are reported together, with the same list.
