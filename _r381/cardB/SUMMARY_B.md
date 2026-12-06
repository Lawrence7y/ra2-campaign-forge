# S381 R381 Card B summary

Verdict: **H1**

Independent raw-byte reconstruction shows a single cdecl format-specifier pipeline: family A walks a format string and calls family B per character, family B branches on signed specifier characters and publishes state through 0xb78bac/0xb78bb0, families C/D consume that state while emitting through object/string pointers; no callback/event dispatch or function-pointer arguments are present, so the shared BSS words are formatting flags/state rather than logging counters.

Hash: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`

Actual harness turn count: **12** (requested 80)

Evidence: `_r381/cardB/result.json`, `_r381/cardB/evidence.txt`

Invariants: 20 total, all pass=True

Direct xrefs: 6 detail-confirmed; BSS accesses: 39 detail-verified (read=12, write=20, readwrite=4, test=3).
