# R297W Static Evidence - slot 0xb782c8 writer/reader closure and dispatcher call-site argument shapes

## Question and discriminating observation
Q1: is global 0xb782c8 a single-writer slot, or aliased/multi-written? The whole-TSV reference census with operand-position classification distinguishes these.
Q2: do the three decoded call sites to dispatcher 0x7d06e8 differ only by alignment arithmetic and gate selection, or is their argument shape materially different? The ret-bounded call bodies and push-source census distinguish these.

## Lead rule-D recomputation
Script: _r297w/lead/ruleD_recompute.py
Result: _r297w/lead/ruleD_recompute_result.txt
Final corrected run: 38/38 PASS, sha256 8e98dd5fe6ca703178894c022f801d047f3f020dbef90f9e7b72698d36a46cec.
First run was 37/38 FAIL solely because the lead check demanded exactly one add/and pair in the 0x7d1063 ret-bounded body; there are two (loop re-entry). The check was corrected to pair-present, and the second run passes 38/38. No card claim changed.

## Cards and verdicts
Free executor 1589 (magpie-anthropic / work/cn:hy4flash-free, 80 requested, succeeded, harness-reported 29 turns 455 seconds, no OVERTIME, self-reported 17 turns): _r297w/cardA/evidence.py, result.txt sha256 23e988699ed7d132f829ae97dc9d3e2d2c28227c591eff906cb68fb6a9d04d33, SUMMARY_A.md. Verdict H1, confirmed by lead recomputation.
Free executor 1590 (magpie-anthropic / work/cn:hy4flash-free, 80 requested, succeeded, harness-reported 11 turns 147 seconds, no OVERTIME, self-reported 7 turns): _r297w/cardB/evidence.py, result.txt sha256 7d03d5a14a4d5e041cf7dd37db837792be419711ed77daa0863618e692a29483, SUMMARY_B.md. Verdict H2, confirmed by lead recomputation.
Auditor 1591 (magpie-anthropic / work/cn:deepseek-v4.1-flash, 50 requested, succeeded, harness-reported 13 turns 80 seconds, no OVERTIME, self-reported 9 turns): _r297w/audit/audit_out.txt sha256 595a2e332521df18da9b2b2d1fb36788cdc95ab5d85ada8c760f2b8840540692. All eight P-lines FAIL because the auditor ran before the executors wrote their files and observed file_count=0. Not trusted and not used. Its independently computed facts agree with lead recomputation. This is an artifact-availability race, not a substantive contradiction; a re-audit would need a dependency-aware dispatch after both cards complete.

## Q1 result (H1)
The single TSV pass over 1392706 rows finds exactly four operand references to 0xb782c8:
- 0x7d06ca 8b35c882b700 mov esi, dword ptr [0xb782c8] (read)
- 0x7d06d2 a3c882b700 mov dword ptr [0xb782c8], eax (the only writer)
- 0x7d06e2 a1c882b700 mov eax, dword ptr [0xb782c8] (read)
- 0x7d06e8 a1c882b700 mov eax, dword ptr [0xb782c8] (read, dispatcher load)
Fake operand 0xb782c9 has zero rows. Therefore H1 holds: one explicit writer, three readers in the decoded image. The store source at 0x7d06c6 is mov eax, dword ptr [esp+0xc]; the setter tail 0x7d06be to 0x7d06e1 contains exactly one read and one write of the global and no other absolute global reference. Runtime slot values, caller identity and callback targets remain out of scope.

## Q2 result (H2)
The three decoded direct call rows are 0x7c9461 e882720000, 0x7d1063 e880f6ffff and 0x7d33df e804d3ffff; fake target 0x7d06e9 has zero hits. Push counts in the twelve rows before each call are 2, 5 and 4 respectively, and the operand kinds are not a common shape. The add 0xf and and 0xfffffff0 pair is absent from the 0x7c9441 to 0x7c946d ret-bounded body containing 0x7c9461, present twice in the 0x7d1038 to 0x7d1076 body containing 0x7d1063, and present once in the 0x7d33bc to 0x7d33f7 body containing 0x7d33df. The auditor claim that all three sites carry the pair is disproved: its 0x7c94a4/0x7c94a7 examples are outside the call-site body because 0x7c9441 is a ret and 0x7c9442 starts a new body. Therefore H2 holds: argument shape is materially different and cannot be reduced to alignment plus gate selection.

## PE anchors and controls
ImageBase 0x400000. Bounded bytes with plus-one negative controls:
- 0x7d06ca 8b35c882b7006a09 vs 35c882b7006a09a3 (different)
- 0x7d06d2 a3c882b700e87ad3 vs c882b700e87ad3ff (different)
- 0x7d06e2 a1c882b700c3a1c8 vs c882b700c3a1c882 (different)
- 0x7d06e8 a1c882b70085c074 vs c882b70085c0740f (different)
- 0x7c9461 e88272000085c059 vs 8272000085c05975 (different)
- 0x7d1063 e880f6ffff85c059 vs 80f6ffff85c0590f (different)
- 0x7d33df e804d3ffff85c059 vs 04d3ffff85c05974 (different)
Corpus sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 rows. PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.

## Housekeeping notes
Card A evidence.py contains one backtick inside a literal used to count backticks in the result; result.txt and SUMMARY_A.md have zero CR and zero backticks, and all delivered result/summary/audit files have zero CR and zero backticks. Gate recheck rc=1 with exactly C16 and C16b FAIL; C16b unpinned measured 74 this round. No gamemd launch, no whole-text detail disassembly, no gate or FACT_INDEX edit, no orphan processes.
