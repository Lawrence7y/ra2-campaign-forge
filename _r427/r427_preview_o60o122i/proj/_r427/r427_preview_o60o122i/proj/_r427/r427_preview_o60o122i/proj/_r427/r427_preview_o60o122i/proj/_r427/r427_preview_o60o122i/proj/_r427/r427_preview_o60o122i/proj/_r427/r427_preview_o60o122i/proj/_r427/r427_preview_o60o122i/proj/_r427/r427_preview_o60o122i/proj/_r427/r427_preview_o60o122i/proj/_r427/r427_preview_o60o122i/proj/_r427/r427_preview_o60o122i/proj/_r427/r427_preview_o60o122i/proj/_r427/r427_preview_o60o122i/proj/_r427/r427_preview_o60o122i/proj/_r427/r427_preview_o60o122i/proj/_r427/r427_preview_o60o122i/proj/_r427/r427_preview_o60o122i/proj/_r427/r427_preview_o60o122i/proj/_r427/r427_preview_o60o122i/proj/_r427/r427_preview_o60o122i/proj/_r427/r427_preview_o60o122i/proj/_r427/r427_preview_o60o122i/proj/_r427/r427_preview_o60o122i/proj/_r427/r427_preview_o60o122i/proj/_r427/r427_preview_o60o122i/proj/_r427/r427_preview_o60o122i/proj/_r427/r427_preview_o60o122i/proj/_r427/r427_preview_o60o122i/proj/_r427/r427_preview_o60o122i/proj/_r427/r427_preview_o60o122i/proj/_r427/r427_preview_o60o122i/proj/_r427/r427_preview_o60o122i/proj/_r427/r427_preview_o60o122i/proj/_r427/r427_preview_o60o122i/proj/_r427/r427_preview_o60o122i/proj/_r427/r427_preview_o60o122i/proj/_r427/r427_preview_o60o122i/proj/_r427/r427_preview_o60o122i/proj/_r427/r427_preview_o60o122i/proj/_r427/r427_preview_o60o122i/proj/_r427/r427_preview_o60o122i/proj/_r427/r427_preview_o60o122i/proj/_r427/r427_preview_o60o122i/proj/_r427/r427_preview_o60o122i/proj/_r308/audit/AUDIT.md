# R308 Audit - independent check

Auditor: hy4flash-free. Budget: 80 turns. Actual turns used: 18.
All files LF only, zero CR, zero backticks.

## Hashes and row count (verified in audit.py, one pass)

| corpus | sha256 | status |
|---|---|---|
| insn.tsv | 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e | match |
| gamemd.exe | 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 | match |
| symbols.json | 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 | match |

TSV rows = 1392706 (matches expected). PE image base = 0x400000.

## Q1 answer

Verdict: H1. There are 22 direct call rows to the four wrappers: 0x7cb416 has 0 callers, 0x7cb428 has 4, 0x7cb44b has 14, 0x7cb47a has 4. Six call sites (0x7cb28b, 0x7cb2db, 0x7d2dd7, 0x7d2def, 0x7d57b5, 0x7d57e1) push an argument loaded from the published 0xb78bc4 object table by a two-hop pattern: mov reg, [0xb78bc4]; mov/push [reg + index*4]. Two additional sites (0x7cb142, 0x7cb18d) push a literal object VA 0x87bf70 in 0x87bf50..0x87c1b0. My explicit link predicate counts any live pushed argument carrying TABLE, OBJVA or ACCESSOR provenance as a link; this yields 8 object-derived argument pushes across 8 call sites and establishes a static data-flow link from the 0xb78bc4 table / object range into the 0x87c2a8 companion array via the wrappers. The remaining callers use stack parameters, constants, call returns or unattributed registers. Histogram: OBJVA 8, STACK 10, UNKNOWN 2, CONST 1, CALLRET 1.

Strict-body evidence for all 22 call sites (nearest preceding ret through call, capped at 200 rows) is in audit_out.txt section 3c; per-call argument sources are in section 3b.

Agreement with SUMMARY_A: AGREE. My H1 and 22-call census match the executor H1 with the same six b78bc4-deref call sites; the executor labels the two literal-0x87bf70 sites constant while my OBJVA predicate counts them as object-range links, but the verdict is unchanged.

## Q2 answer

Verdict: H1. My independent bounded backward-taint predicate (max 4 rounds, 80-row strict body) attributes 442 disp-0x10 writable memory destinations to object-family pointers via TABLE, OBJVA or ACCESSOR provenance. Value-category histogram: call_derived 313, immediate 74, register_unclassified 55. One category (call_derived) covers a strict majority (313 of 442), so a dominant value pattern exists and supports one field meaning. All attributable writes with prev5/next5 context are in audit_out.txt section 4; PE byte anchors for 12 of them are in section 6 and all matched.

Agreement with SUMMARY_B: UNVERIFIED. The executor file _r308/cardB/SUMMARY_B.md is not present in the corpus; my verdict H1 agrees with the executor result.txt verdict H1, and both agree that a dominant category exists, though my taint closure yields 442 attributable writes and a call_derived-dominant histogram whereas the executor result.txt yields 209 writes and a register-unclassified-dominant histogram.

## Controls

- Three data hashes: all match; TSV row count matches.
- Positive control wrappers: all four (0x7cb416, 0x7cb428, 0x7cb44b, 0x7cb47a) reconstruct and contain a known direct call to 0x7cd9f5 or 0x7cda56: OK.
- Positive control publication loop: 0x7cb397 load from 0xb78bc4, 0x7cb39d store [ecx+edx], 0x7cb3a0 +0x20, 0x7cb3a3 +4, 0x7cb3a6 cmp 0x87c1d0, 0x7cb3ab backedge; 20 iterations: OK.
- Negative control fake wrapper 0x7cb417: 0 direct call rows: OK.
- Negative control fake displacement 0x11: 113 distinct writable destinations, excluded from +0x10 histogram: OK.
- PE anchors: 12 call sites each with 0xE8 first byte, computed target equals TSV operand; 12 attributable writes byte-match TSV rows. Object VA 0x87bf50 and companion 0x87c2a8 bytes read from .data.
- Result hygiene: CR count 0, backtick count 0 in audit_out.txt; audit.py and AUDIT.md also zero CR and zero backticks.

## Artifacts

- audit.py: one-pass streaming script (TSV pass plus bounded PE reads).
- audit_out.txt: full evidence output (2461 lines).
- AUDIT.md: this file.

## Turn count

Actual turns used by this auditor: 18.
