# Backlog

Ideas that are out of scope for now. Nothing here is planned work until İdil decides so.

1. Passive JS security observations: e.g. auth token stored in localStorage (found during manual spot check, candidate #4). Out of scope for now.
   - Preliminary count for a rule about keys in JavaScript (2026-12-16, offline, no values recorded): 0 of the 91
     external URLs outside `main.js` contain a value that `redaction.py` marks as a secret. Service keys are
     stored in separate constants and joined to the URL at runtime: at least 5 in `chunk-efcD3uPo.js` (Infura 1,
     Alchemy 1, Pocket 1, QuickNode 1, and 1 shared by a list of RPC addresses). A rule that looks only at URLs would miss them.
   - Many other long constants are not secrets (contract addresses, curve parameters, alphabets), so the rule
     needs the context and not only the shape.
