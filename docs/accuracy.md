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

## The command

`ghostmap measure <evidence folder> --label development|official [--expected-head <hash>] [--lang en|tr|both]` sends nothing.
It checks the evidence, reads the frozen list and writes `reports/<run>/accuracy.json` and the HTML report with a section
"How accurate is GhostMap?". `official` is refused for a run that is not official. `ghostmap report` never shows this section
(D27).

- A `request` counts when GhostMap requested the path, the answer had a status from 200 to 399 (a redirect counts), and it was
  not the default answer. Canary requests never count.
- Why a challenge was missed is read from the evidence: not extracted, a standard path GhostMap does not request yet, found but
  not requested (with the prober's reason; D11 is shown as GhostMap's own policy), not answered with success, only the default
  answer, judged inconclusive, no such check yet, the check found nothing, or a D20 rule that does not exist yet.
- Findings that answer no challenge are listed. A person's verdict for each one is read from
  `docs/accuracy/verdicts-<run>.json`; until it exists, the report says "verdict pending".

## Simulated naive scanners (D28)

`ghostmap measure ... --naive` also simulates two naive scanners on the same stored responses; nothing is sent. They are
simulations, not real tools.

- **(a) naive-judging:** no trust layer, no canary requests. Every 200 answer of a probe or the source map is reported as
  "exists"; every `issue` of a check is reported once for each path. Check results on canary paths are left out.
- **(b) naive-context:** as (a), and every `not_applicable` result is reported as a problem too.
- Each naive finding is classed: `same_as_ghostmap` (the check and path of a GhostMap finding), `duplicate` (a path GhostMap
  shows inside a finding), `dropped_by_trust` (GhostMap did not report it), `existence_claim`, `false_alarm_candidate`.
- Candidates: an "exists" claim whose answer has the bytes of the home page (its hash in `collection.json`, not the canary),
  and in (b) every `not_applicable` result. Only the candidates İdil decided as false alarms in
  `docs/accuracy/naive-review-<run>.json` count.
- Real header scanners may also report missing CSP or frame protection on JSON responses; this simulation does not count
  such rows, so its false-alarm numbers are deliberately conservative. (GhostMap's CSP and frame checks look only at HTML
  answers, so such rows would be results nobody observed.)
- İdil decides every candidate: `false_alarm`, or `duplicate` (the same root cause as a GhostMap finding, counted as a
  duplicate, not as a false alarm). A review that leaves a candidate undecided is refused.
- Output: `reports/<run>/naive.json`, `naive.md` (copied to `docs/accuracy/naive-<run>.md`) and a short table in the HTML.

## Runs

- `trial-2`: development measurement. Its results were known before the list was frozen.
- The official run: the main numbers. It is the first run measured with the frozen list.
- If checks are added later, the results before and after are reported together, with the same list.
