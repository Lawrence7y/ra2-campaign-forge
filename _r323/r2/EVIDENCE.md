# R323-R2 Static Main Attack Evidence

Round R323-R2, 2026-12-05. Static only. No gamemd.exe launch, no whole-text detail disassembly, no dynamic inference, no gate or FACT_INDEX edit. Corpus TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706; PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000.

## Questions and verdicts

Q1: does the vptr-like store at 0x7d13fc belong to the same static object family as the field-0x50 chains at 0x7d4881, 0x7d4a6e and 0x7d58f6. Verdict H2 indirect shared helper only. 0x7d13fc is the second instruction of a strict three-row helper entered at 0x7d13f7 to 0x7d140a: 0x7d13f8 mov eax,dword ptr [esp+4]; 0x7d13fc mov dword ptr [eax+0x50],0x87cb20; 0x7d1403 mov dword ptr [eax+0x14],1. Whole-corpus direct calls to 0x7d13fc are zero. The only direct calls to helper entry 0x7d13f8 are 0x7d13bf and 0x7d144a, and 0x7d144a lies inside 0x7d140b, which is called by 0x7d4881, 0x7d4a6e and 0x7d58f6. This establishes an indirect shared-helper relation, not a direct same-family constructor link and not runtime object identity.

Q2: can the allocation-helper indirect calls be pinned to concrete slots and the retry callback. Verdict H1 exact slot resolution, narrowly. 0x7c94b3 bytes ff1578127e00 decode call dword ptr [0x7e1278]; 0x7c9461 bytes e882720000 decode direct call 0x7d06e8. PE raw32 at 0x7e1278 is 0x00410c70, not 0x7d06e8, and the retry callback itself has call eax at 0x7d06f5 with eax sourced from absolute 0xb782c8. Therefore the static slot target is unresolved and the claim that the slot runtime target is 0x7d06e8 is unsupported.

## Key byte anchors

0x7d13fc raw32 c7405020 at file offset 0x3d13fc. 0x7d144a raw32 e8a9ffff at 0x3d144a. 0x7d4881 raw32 e885cbff at 0x3d4881. 0x7d4a6e raw32 e898c9ff at 0x3d4a6e. 0x7d58f6 raw32 e810bbff at 0x3d58f6. 0x7c944d raw32 e81c0000 at 0x3c944d. 0x7c9461 raw32 e8827200 at 0x3c9461. 0x7c94b3 raw32 ff157812 at 0x3c94b3. 0x7e1278 raw32 700c4100 at 0x3e1278, dword 0x00410c70.

## Subagents and recomputation

Three free HY4 cards at 80 requested turns: task 2073 executor A used 19 harness turns 3.33 min for Q1, task 2074 executor B used 15 harness turns 5.27 min for Q2, task 2075 auditor used 18 harness turns 5.68 min. No OVERTIME. Auditor reported 10 AGREE 4 DISAGREE 1 UNSUPPORTED, where all DISAGREE and UNSUPPORTED are exception subitems explicitly rejecting runtime identity, constructor link, positive same-family claim, raw32 equality and runtime slot target. Main verdicts C0 A1 A2 A3 A4 B1 B2 B3 B4 V1 were all AGREE.

Lead rule-D script _r323/r2/lead/ruleD_recompute_r323r2.py: 39/39 PASS positive. Negative control flips one decoded-row expectation and yields FAIL as required. It independently verifies corpus and PE hashes, physical row count, parse failures, helper boundaries, exact decoded rows, direct-call census, chain heads, PE anchors, six executor files and three audit files hygiene, audit tally and audit file hashes.

## Artifacts

_r323/r2/QUESTIONS.md, cardA/evidence.py, cardA/result.txt, cardA/SUMMARY_A.md, cardB/evidence.py, cardB/result.txt, cardB/SUMMARY_B.md, audit/evidence.py, audit/result.txt, audit/AUDIT.md, lead/ruleD_recompute_r323r2.py, lead/ruleD_positive.out, EVIDENCE.md.
