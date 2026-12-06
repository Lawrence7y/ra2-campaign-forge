# R302 S302 Static Evidence - initializer caller shapes and peripheral globals

Note: _r302 was previously used by an older track (tasks 1521 to 1523). Its original EVIDENCE_R302.md is preserved unchanged; this file is the evidence for the current S302 cards (tasks 1597 to 1599). The older cardA/cardB/audit artifacts were overwritten by the current cards, so only the preserved original evidence file documents that track.

## Questions and discriminating observations
Q1: do the six decoded direct callers of initializer 0x7d10c2 share one argument-setup family, or split into distinct modes? The distinguishing observation is the whole-TSV call census plus ret-bounded caller bodies with push counts, push operand kinds and alignment arithmetic.
Q2: are globals 0x7e12a8 and 0x7e12b0 only single-call indirect dispatch slots inside 0x7d10c2, or do they have more decoded references elsewhere? The distinguishing observation is the whole-TSV exact-token reference census and bounded PE byte identity.

## Cards, verdicts and turn counts
Free executor 1597 (magpie-anthropic / work/cn:hy4flash-free, 80 requested, harness-reported 29 turns 623 seconds, [OVERTIME: 10.38 min versus 8.0 min budget recorded by harness], no other overtime note): _r302/cardA/evidence.py, result.txt sha256 271698dd5156f3b095e9921aca8c00d48a624cc67b0511dc179882e809768970, SUMMARY_A.md. Verdict H2, confirmed by lead recomputation.
Free executor 1598 (magpie-anthropic / work/cn:hy4flash-free, 80 requested, harness-reported 19 turns 172 seconds, no OVERTIME): _r302/cardB/evidence.py, result.txt sha256 c1b1b869695ce762a4a1345b946e39b96fdf93c72f1a867e39807261a00134f6, SUMMARY_B.md. Verdict H2, confirmed by lead recomputation.
Auditor 1599 (magpie-anthropic / work/cn:deepseek-v4.1-flash, 50 requested, harness-reported 22 turns 282 seconds, no OVERTIME): _r302/audit/audit_out.txt. Nine P checks all PASS, but its non-fatal precision caveats were independently assessed by lead.

## Q1 result (H2)
The single streaming TSV pass over 1392706 rows finds exactly six decoded direct calls to 0x7d10c2, at 0x7c98e7, 0x7cb106, 0x7d3793, 0x7d37bb, 0x7dd089, 0x7dd0b7. The six e8 rel32 targets recompute to 0x7d10c2 from PE bytes. Fake target 0x7d10c3 has zero TSV operand rows and all six plus-one PE controls differ.

Pre-call push counts in site order are 10, 9, 8, 8, 9, 8. Push operand sequences are six distinct keys. No add 0xf and and 0xfffffff0 alignment pair appears in any caller body, and no near-call zero-test gate appears within five rows of any call. All six bodies contain at least one forward branch within the body. H1 is refuted.

Auditor caveat: Card A's label Target-as-operand rows (0x7d10c2): 0 describes a row-address filter, not an operand filter. Its value is correct because no row other than the six calls names the target in operands. The near-call gate NO means only five-row adjacency; several bodies contain earlier global compares or branches whose taken direction bypasses the call. H2 does not depend on either caveat.

## Q2 result (H2)
The single streaming TSV pass finds 13 exact-token references: seven on 0x7e12a8 and six on 0x7e12b0. Fake operands 0x7e12a9 and 0x7e12b1 have zero hits. All 13 are indirect control-flow destinations: 11 call dword ptr rows and 2 jmp dword ptr rows at 0x7dceb6 and 0x7dcebc. There are zero decoded writers and zero non-call data readers.

Only three references lie in the ret-bounded body beginning at 0x7d10c2: 0x7d1104, 0x7d1120 and 0x7d1169. Ten references lie in other bodies near 0x7da2f8 and 0x7dce60. H1 is refuted.

PE bounded bytes: 0x7d1104 = ff15a8127e0085c0, 0x7d1120 = ff15b0127e0085c0, 0x7dceb6 = ff25b0127e00ff25, 0x7dcebc = ff25a8127e00ff25. All plus-one controls differ. Corpus sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 rows. PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.

## Lead rule-D recomputation
Script: _r302/lead/ruleD_recompute.py. Result: _r302/lead/ruleD_recompute_result.txt. Final run 24 of 24 PASS after one lead-script correction: the first version compared a shifted substring for the plus-one PE control, which naturally matched; comparing full 8-byte strings fixed it. No card claim was changed. Independently recomputed: TSV and PE hashes, row count, six call sites and one row each, six e8 targets, push counts 10/9/8/8/9/8, six distinct push shapes, 7/6/0/0 global census, 11 calls plus 2 jumps plus 0 other, four PE anchors, fake-target and fake-global zero controls, file hashes, zero CR and zero backticks, verdicts and turn-count statements.

## Gate and housekeeping
Gate recheck from lead/next_re_20261117_r14: rc=1, exactly two FAIL C16 and C16b; C16 unpinned 76 this round. No gate or FACT_INDEX edits. No gamemd launch, no whole-text detail disassembly, no orphan processes. Runtime slot values, callback target identity, allocation success, object identity and heap state remain out of scope and belong to win-main dynamic.
