# R353 Evidence — static gamemd.exe caller contexts and 0x7ca090 classification

## Question and distinguishing observation

Question: can the callers of release helper 0x7c93e8 be treated as one uniform producer family, and is 0x7ca090 called from 0x7cf7e8 a destructor or an internal list helper?

Observation that distinguishes candidates: exact E8 caller rows with pre/post windows and key-push forms; exact ret-bounded body of 0x7ca090 with IAT releases, direct calls and store classes.

## Card A — 0x7c93e8 callers

Verdict H2 (mixed contexts). Corpus E8 call sites targeting 0x7c93e8: 172. Key forms: immediate_9=0, other_immediate=0, register_derived=146, stack_derived=10, unknown=16. Post-call test/cmp/branch row counts vary; no uniform producer family is supported by static bytes.

Function body 0x7c93e8..0x7c942f, 29 rows, two rets at 0x7c9416 and 0x7c942f. Three `push 9` rows at 0x7c93f1, 0x7c940b and 0x7c9417. Direct calls: 0x7c93f3 to 0x7cd9f5, 0x7c940d and 0x7c9419 to 0x7cda56, plus 0x7c93f9 to 0x7cf7bd and 0x7c9406 to 0x7cf7e8. IAT HeapFree at 0x7c9428 slot 0x7e127c hint 415.

No runtime claim, no branch-taken claim, no claim that a key value is 9 at runtime.

## Card B — 0x7ca090

Verdict H2 (internal helper). Body 0x7ca090..0x7ca1ee, first c3 ret, 113 rows. Zero IAT release calls in body; zero direct calls into 0x7cf7e8, 0x7c93e8, 0x7cf7bd, 0x7cd9f5 or 0x7cda56. Pointer-relative stores 18; global absolute 0; table based 0. Corpus E8 call sites of 0x7ca090: 188.

The linear E8 row at 0x7ca1d8 decodes to 0xf07d1e7e and lies in jump-table data with dwords 0x7ca1e8, 0x7ca1f0, 0x7ca1fc and 0x7ca210; it is not treated as a real direct call. No runtime claim is made.

## Controls and hashes

TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 physical rows, 0 parse failures. PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, image base 0x400000. Fake targets 0x7c93e9 and 0x7ca091 have zero matching E8 call rows.

Lead recompute `_r353/lead/lead_recompute.txt`: 47/47 PASS including PE-to-TSV byte agreement at all 15 critical addresses. Lead audit recompute `_r353/audit/lead_audit_recompute.txt`: 6/6 PASS. Cross-family audit task 2154: 8/8 PASS, CONFIRM, no OVERTIME.

## Turn accounting

Free HY4 executor 2152 requested 80 turns, used 13, succeeded, no OVERTIME. Free HY4 executor 2153 requested 80 turns, used 31, succeeded, no OVERTIME. Free HY4 cross-family auditor 2154 requested 65 turns, used 26, succeeded, no OVERTIME.

## Hygiene

No gamemd launch, no whole-text detail disassembly, no dynamic inference, no gate or FACT_INDEX edit, no orphan forensic processes.
