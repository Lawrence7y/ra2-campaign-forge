# R311 Static Evidence: 0x7d140b caller families and 0x7d1472 destructor-style body

All numbers below were measured from decoded TSV rows and bounded PE byte reads. No game launch, no whole-text detail disassembly, no dynamic values and no gate or FACT_INDEX modification.

## Questions and distinguishing observations

Q1: do the 18 direct callers of 0x7d140b form one static family reaching the 0x87c7a8 sentinel lifecycle, or do they split into distinguishable families? Distinguishing observation: the complete direct-call xref list, each enclosing function start under the nearest-earlier-ret-plus-one predicate, and whether each strict body references 0x87c7a8, calls 0x7d1386 or 0x7d13da, or writes field +0x50 with 0x87cb20.

Q2: is the zero-direct-xref body at 0x7d1472 an orphan dead stub, or is it statically connected to the 0x87c7a8 sentinel lifecycle? Distinguishing observation: direct call and jmp xrefs, the strict body from 0x7d1472 through its first ret, the tail sentinel push at 0x7d1504, and the indirect call slots 0x7e12ac and 0x7e12b8.

## Corpus anchors

- _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 rows.
- ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
- out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.
All three hashes and the row count were reproduced by lead, both executors and the auditor.

## Q1 verdict H2, lead rule-D

A direct call xref is a decoded row with mnemonic call and operand exactly 0x7d140b. There are exactly 18 xrefs: 0x7c9cce, 0x7cb49d, 0x7cb4aa, 0x7cb915, 0x7cd4a5, 0x7d168e, 0x7d1697, 0x7d4881, 0x7d4a6e, 0x7d4bcf, 0x7d4bd8, 0x7d52c3, 0x7d5802, 0x7d58f6, 0x7dc1ec, 0x7dc1fd, 0x7dc223 and 0x7dc22e. The four previously disputed rows are present. Fake target 0x7d140c has zero xrefs.

Under the nearest-earlier-ret-plus-one enclosing-function predicate there are 16 distinct starts. Exactly one start, 0x7d482c, is lifecycle-linked in its strict body: it has one 0x87cb20 reference at 0x7d4888, one field +0x50 write at 0x7d48a0, and no sentinel or 0x7d1386/0x7d13da call. The other 15 starts have zero counts for all five lifecycle predicates. Therefore the caller set is multiple static families under the published predicate, verdict H2. The called body 0x7d140b itself contains a sentinel reference, but the published predicate counts only caller strict bodies, so that fact does not change the verdict.

## Q2 verdict H1, lead rule-D

Direct call xrefs to 0x7d1472 are zero, direct jmp xrefs are zero, token hits outside the row at 0x7d1472 itself are zero, and fake target 0x7d1473 has zero xrefs.

The strict body of 0x7d1472 has 62 rows through the ret at 0x7d1511. The entry row reads 0x87c7a8; 0x7d1477 compares it with -1 and 0x7d147a jumps to the ret on the sentinel default. The body frees fields +0x24, +0x28, +0x30, +0x38, +0x40, +0x44 and +0x50 through 0x7c93e8, skipping the default second-table value at 0x7d14ed where eax is compared with 0x87cb20 after loading [esi+0x50] at 0x7d14ea. The tail at 0x7d1504 pushes the same sentinel before an indirect call through 0x7e12ac at 0x7d150a. An earlier branch at 0x7d148a calls indirectly through 0x7e12b8. The two slots have 4 and 3 decoded operand hits respectively, including thunk jmps at 0x7dcec2 and 0x7dceda. Under the published predicates this is a static connection to the sentinel lifecycle, verdict H1; direct call reachability is not claimed.

A first lead predicate run marked the adjacent +0x50 compare as FAIL because the load and compare are on separate rows. The predicate was refined to load-plus-compare and recorded as PASS_REFINE. The indirect slots are data in .rdata with no decoded TSV row of their own, so TSV-byte comparison is not applicable there; their file-backed dwords were read with pefile and recorded as N_A.

## PE byte anchors

- 0x7c9cce off 0x3c9cce: e8387700006a0889450c5933c08d7de0
- 0x7cb49d off 0x3cb49d: e8695f00008b4c2404894814c3e85c5f
- 0x7cb4aa off 0x3cb4aa: e85c5f00008b481469c9fd43030081c1
- 0x7cb915 off 0x3cb915: e8f15a00008b4d088945fc85c975038b
- 0x7d1472 off 0x3d1472: a1a8c7870083f8ff0f8491000000568b
- 0x7d1504 off 0x3d1504: ff35a8c78700ff15ac127e005ec3ff25
- 0x7e12ac off 0x3e12ac: 580d4100380d41007c0d41008c0d4100
- 0x7e12b8 off 0x3e12b8: 8c0d41009a0d4100ae0d4100c00d4100

All six code anchors match the TSV byte column. The last two are the indirect-slot pointer tables and are N_A for TSV-byte comparison.

## Controls and task accounting

- Positive Q1: 18 callers and the four disputed rows present, PASS.
- Negative Q1: fake 0x7d140c zero, PASS.
- Positive Q2: sentinel rows at 0x7d1472 and 0x7d1504 present, PASS.
- Negative Q2: fake 0x7d1473 zero, PASS.
- Lead rule-D: _r311/lead/ruleD_full.txt; earlier compact pass _r311/lead/ruleD_recompute.txt.
- Task 1855, free executor, succeeded, 10 turns, 4.12 min, wait budget 1.0 min, OVERTIME flagged by wait. Verdict H2.
- Task 1856, free executor, succeeded, 12 turns, 2.95 min, wait budget 1.0 min, OVERTIME flagged by wait. Verdict H1.
- Task 1857, free auditor, succeeded, 25 turns, 3.58 min, budget 8.0 min, no overtime. A1, A2, B1 and B2 all PASS. Auditor agrees with both executors and lead; lead had already reproduced every claim before reading the audit.

All deliverables are LF only and free of backticks. Card B evidence script contained one literal backtick in a sanitizer string; the copied canonical script was sanitized and the text deliverables were always clean.

## Scope

No gamemd.exe launch, no Win32 or DirectDraw injection, no runtime values, no whole-text detail disassembly, no orphan process, no gate or FACT_INDEX change. Four-piece sections 2.557, 1607, XX and the R311 board record were appended with wx backups, old sha256 and CR assertions, single writes and readback verification.
