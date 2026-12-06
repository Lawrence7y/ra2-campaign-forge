# R323AA evidence: whole-corpus offset census and decoded-body dominance

## Questions and distinguishing observations

- Q1: are the four base-esi displacement accesses 0x10, 0x14, 0x13e8 and 0x13ec confined to the strict parent body as one write and zero reads? Distinguishing observation: complete-corpus census by base, displacement and read or write class.
- Q2: do 0x665663 and 0x6664e3 dominate the scalar stores in the strict parent body once decoded control-flow edges are considered? Distinguishing observation: block-level dominator sets over reachable blocks.

## Verdicts

- Card A, task 2035: H1. Whole-corpus base-esi accesses are not confined to the strict parent body. The four target writes remain unique inside the body, but there are 3765 base-esi accesses outside it, including reads of the rare tail fields.
- Card B, task 2036: H1 under the decoded-body CFG. Both queried writes dominate their corresponding stores. The decoded body has no branch between the writers and stores, so this is not a dynamic execution-order claim.
- Auditor, task 2037: AGREE with both executor cards. It noted that fstp at 0x66fe26 is a strict memory store although Card A bucketed it as other, which strengthens H1 and does not change the counts needed for the verdict.
- Lead rule-D recomputation _r323_aa/lead/ruleD_recompute_aa.py: 27 checks, 27 PASS, 0 FAIL.

## Exact counts

- Corpus physical lines: 1392706. Card B treated the first line as a header and reported 1392705 data rows; both conventions were independently verified.
- TSV sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e.
- PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
- Base-esi qualifying bracket occurrences: 3769 total, 1623 writes, 1939 reads, 207 other, 3765 outside parent.
- Per displacement: 0x10 has 1226 writes, 1213 reads, 105 other and 2543 outside; 0x14 has 395 writes, 724 reads, 101 other and 1219 outside; 0x13e8 has 1 write, 1 read, 1 other and 2 outside; 0x13ec has 1 write, 1 read, 0 other and 1 outside.
- Non-esi qualifying bracket occurrences: 33643 total, 10237 writes, 15843 reads and 7563 other.
- Strict parent body 0x665647..0x667a26 has 1628 rows. Four parent target writes: 0x66567c 895e10 [esi+0x10], ebx; 0x66567f 895e14 [esi+0x14], ebx; 0x66714a 899ee8130000 [esi+0x13e8], ebx; 0x667157 89aeec130000 [esi+0x13ec], ebp.
- Rare-field outside hits: 0x66fe06 8b8eec130000 mov ecx, [esi+0x13ec]; 0x66fe0c 8b96e8130000 mov edx, [esi+0x13e8]; 0x66fe26 dd9ee8130000 fstp qword ptr [esi+0x13e8].

## CFG

- Excluding the leading 0x665647 ret, the analyzed entry is 0x66564a. Calls are treated as fall-through only for intra-body dominance; decoded jumps and ret rows bound blocks.
- Block count 111, edge count 112, reachable blocks 111, dominator iterations 1.
- 0x665663 is in block B0; 0x6664e3 is in block B49; 0x66714a and 0x667157 are both in block B105.
- Incoming edge to B105 is B104 to B105 by fall-through at 0x66713a. Incoming edge to B49 is B48 to B49 by fall-through at 0x6664b1.
- Dominance: 0x665663 dominates 0x66714a YES; 0x6664e3 dominates 0x667157 YES. Two jumps exist at 0x6678a8 and 0x667a1b, both after the stores.

## PE anchors and controls

- Image base 0x400000. PE anchors: 0x665663 file offset 0x265663 dword0 0x06c7db33; 0x66567c 0x26567c 0x89105e89; 0x66567f 0x26567f 0x89145e89; 0x6664e3 0x2664e3 0xf00000bd; 0x66714a 0x26714a 0x13e89e89; 0x667157 0x267157 0x13ecae89.
- Fake anchors: 0x665664 0x0f06c7db; 0x66567d 0x5e89105e; 0x665680 0x4689145e; 0x6664e4 0x3ff00000; 0x66714b 0x0013e89e; 0x667158 0x0013ecae.
- All fake addresses absent from decoded TSV; all hashes match; target rows unique; all nine subagent output files are LF only with zero CR and zero backticks.
- Free HY4 tasks: 2035 26 framework turns 8.78 min with OVERTIME note against the 8-minute minimum budget; 2036 24 turns 3.87 min; 2037 15 turns 4.65 min; all requested 80 turns. No gamemd.exe launch, no whole-text detail disassembly, no dynamic inference, no gate or FACT_INDEX edit, no orphan forensic process.
