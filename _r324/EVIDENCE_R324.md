# R324 Static Main Attack Evidence

Round R324, date 2026-12-05. Static only. No gamemd.exe launch, no whole-text detail disassembly, no dynamic inference, no gate or FACT_INDEX edit.

## Questions and verdicts

Q1: inside the ret-bounded fragment 0x66d527..0x671e8b, can any conditional esi or ecx definition after 0x66d547 reach one of the tail accesses 0x66fe06, 0x66fe0c or 0x66fe26 while bypassing the writer block, with every call and indirect branch treated as a may-clobber boundary? Verdict H1: no bypass was found. The fragment has 5069 decoded rows, 3 esi writes, 982 ecx writes, 983 conditional writes, 719 direct calls, 65 direct jmps and zero indirect call or jmp rows. Card A reported a 1014-block, 2044-edge baseline CFG and writer removal leaving 2042 edges. Lead rule-D replication produced the narrower decoded graph with 1012 blocks, 2042 edges, all blocks reachable and the writer block in every tail dominator set. Tail 0x66fe06 and 0x66fe0c share block 661 with dominator set size 282; tail 0x66fe26 is block 662 with dominator set size 283. After removing the writer block, zero conditional definition blocks reach any tail block. The block-count difference is a leader-rule difference, not a bypass: both graphs agree on writer dominance and zero conditional-definition bypass. This is a decoded-CFG statement, not a runtime execution-order claim.

Q2: which strict ret-bounded owners read or write 0x87cb98, 0x87cb9c, 0x87cba0 and 0x87cba4, and does a decoded store write the count at 0x87cba4? Verdict H2: there are 13 exact decoded reference rows in five nearest-ret owner windows. Counts are 4/2/4/0/0 for 0x87cb98, 4/2/4/0/0 for 0x87cb9c, 2/1/2/0/0 for 0x87cba0 and 3/3/3/0/0 for 0x87cba4 in the order total/owners/reads/writes/address-only. The three count reads are at 0x7d48de, 0x7d4b96 and 0x7d5a32 in three distinct owners, and no decoded row writes an immediate or register into 0x87cba4. Four base-register loads in owners 0x7d4a10..0x7d4b91 and 0x7d58f0..0x7d5a2d are followed by bounded same-owner base uses. PE anchor 0x87cb90 maps to file offset 0x47cb90 with dwords 8,0,3,7,120,10; the four target dwords are 3,7,120,10. The prior-evidence addresses 0x7d4992, 0x7d49b9 and 0x7d49e6 are absent from the corpus, while byte-identical operand rows exist 0x100 lower at 0x7d4892, 0x7d48a9 and 0x7d48de; this discrepancy is preserved, not silently normalized.

## Executor and auditor cards

Task 2047 executor card r324_a_cond_defs, magpie-anthropic work/cn:hy4flash-free, 80 requested turns: succeeded, 18 framework turns, 1.98 minutes, no OVERTIME. Delivered _r324/a/evidence.py, result.txt, SUMMARY_A.md; verdict H1. The summary reports one effective evidence pass after two self-correction executions.

Task 2048 executor card r324_b_global_owners, magpie-anthropic work/cn:hy4flash-free, 80 requested turns: succeeded, 23 framework turns, 6.08 minutes, no OVERTIME. Delivered _r324/b/evidence.py, result.txt, SUMMARY_B.md; verdict H2. The summary reports 8 local turns and honestly records the positive-control address discrepancy.

Task 2049 audit was dispatched with a stale card identity and was superseded in-session. Task 2050 audit card r324_audit, magpie-anthropic work/cn:hy4flash-free: succeeded, 21 framework turns, 2.63 minutes, no OVERTIME. The final _r324/audit/AUDIT.md reports AGREE 10, DISAGREE 0, UNSUPPORTED 0. Both audit runs were reclaimed in this session; no child remained orphaned.

## Lead rule-D recomputation

Lead script _r324/lead/ruleD_recompute_r324.py streamed the TSV once, read bounded PE headers and anchors, rebuilt the CFG independently, recomputed exact global-reference classes and owner windows, checked executor and audit output hygiene, and ran with positive and negative expectations. Positive run: 42/42 PASS, exit 0, output _r324/lead/ruleD_positive.out. Negative control changed two expected values and produced 40/42 PASS, exit 1, with exactly the two intended failures in _r324/lead/ruleD_negative.out.

Controls: corpus sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e PASS, 1392706 rows PASS; PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 PASS; exact anchor rows and four 64-byte PE anchors PASS; fake instruction rows and fake global tokens zero PASS; owner windows all present PASS; output files zero CR and zero backticks PASS. The lead rule-D CFG centers use 1012 blocks, 2042 edges and tail blocks 661/661/662; card A centers use 1014 blocks, 2044 edges and tail blocks 662/662/663. Both agree on writer dominance and zero conditional-bypass paths, and this document preserves both statistics instead of merging them.

## Artifact hashes

- _r324/a/evidence.py sha256 75e241127e9c3e0c028a9a47340eec3504c5241d1663a89a6d47ff4e6702b2b8 bytes 23353 CR 0 backticks 0
- _r324/a/result.txt sha256 ac538e28d2b48a45a51a11d31ba3f29792ca128cbcbca0070fdf7b8d07c18d9b bytes 801270 CR 0 backticks 0
- _r324/a/SUMMARY_A.md sha256 c70acc40cefb8fdb9f588a4449d91e7089fda4038e6a48ff9067211978d2893a bytes 173972 CR 0 backticks 0
- _r324/b/evidence.py sha256 65951e225548326825d2dadbb39c5d937bba1ecc7c5bb0b1b34d5f0b0b676f50 bytes 16217 CR 0 backticks 0
- _r324/b/result.txt sha256 fc460b43cb661aa6e7ec16524335bf024124b81a15e0325f7c1c3a44ac5af56a bytes 11305 CR 0 backticks 0
- _r324/b/SUMMARY_B.md sha256 6a1ec95f22cf3718790910b8359da6e7107791f16c43074cd31238c1d04bb5d1 bytes 5246 CR 0 backticks 0
- _r324/audit/AUDIT.md sha256 c0fe0fbda4c69277c2385e5433e08d900715380f9ece5bbed77bc23e42a44a87 bytes 6906 CR 0 backticks 0
- _r324/lead/ruleD_recompute_r324.py sha256 124435281a1bd27c5cbe4216421ad24f2b249f954a46e80d74f51277acd0aeda bytes 20340 CR 0 backticks 1
- _r324/lead/ruleD_positive.out sha256 7d1ae5064a958a6cef5b67ca465bdf65d971d473ac3bfe10e170c459375073e8 bytes 3260 CR 0 backticks 0
- _r324/lead/ruleD_negative.out sha256 6a31a21a978cee69c20def18988d0e7804f6b81f764be05d29c026873789d22c bytes 3259 CR 0 backticks 0

## Scope limits

Static byte-level evidence only. No gamemd.exe launch, no whole-text detail disassembly, no dynamic inference, no gate or FACT_INDEX edit. F23 and F35 remain unraised. No orphan forensic process remained at closeout.
