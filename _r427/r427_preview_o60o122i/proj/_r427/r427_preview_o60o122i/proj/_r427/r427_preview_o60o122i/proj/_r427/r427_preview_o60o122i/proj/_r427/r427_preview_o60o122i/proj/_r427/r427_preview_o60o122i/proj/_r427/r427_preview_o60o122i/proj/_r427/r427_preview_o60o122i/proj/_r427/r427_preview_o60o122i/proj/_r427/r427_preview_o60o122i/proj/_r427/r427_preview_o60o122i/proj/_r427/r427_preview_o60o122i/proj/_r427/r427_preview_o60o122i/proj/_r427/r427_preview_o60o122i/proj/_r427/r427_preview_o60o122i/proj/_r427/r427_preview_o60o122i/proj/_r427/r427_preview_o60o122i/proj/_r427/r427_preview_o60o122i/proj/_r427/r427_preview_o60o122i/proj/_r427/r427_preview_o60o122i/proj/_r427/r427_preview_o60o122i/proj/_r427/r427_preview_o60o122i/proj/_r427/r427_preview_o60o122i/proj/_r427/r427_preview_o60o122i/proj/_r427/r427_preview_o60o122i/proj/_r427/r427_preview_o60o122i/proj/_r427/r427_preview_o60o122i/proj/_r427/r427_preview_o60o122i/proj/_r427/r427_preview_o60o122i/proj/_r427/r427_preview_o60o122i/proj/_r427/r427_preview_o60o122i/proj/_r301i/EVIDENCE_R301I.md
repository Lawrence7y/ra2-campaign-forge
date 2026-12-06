# R301I Static Evidence - global comparisons and bounded allocator chain

## Questions and discriminating observations

Q1: are the comparisons at 0x7d1059 and 0x7d33d5 on 0xb782c4 evidence of a shared capacity or state field for the 0x7c9430 allocation chain? Discriminator: exact bytes, strict enclosing bodies, direct allocation-chain calls, and operand hits on 0xb782c4 and 0xb782c8.

Q2: does 0x7c9442 implement a size-bounded allocation retry and is 0x7c946e an allocator with multiple independent callers? Discriminator: strict bodies, stack offset of the bound comparison, propagation of the returned pointer, and raw-rel32 E8 in-edge census.

Both work items are independent. No runtime claim is made.

## Inputs and controls

PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 rows, 4 columns, zero skipped.
Image base 0x400000. All four probed VAs map into the .text section and their 16-byte PE windows begin with the TSV bytes.
Positive controls: push at 0x7c9430, call at 0x7c97a1 to 0x7c9430, call at 0x7d0f55 to 0x7c9430, comparison bytes 833dc482b70000 at both 0x7d1059 and 0x7d33d5.
Negative controls: fake tokens 0xb782c5 and 0xb782c9 have zero exact operand hits; fake E8 targets 0x7c9431, 0x7c9443, 0x7c946f, 0x7d105a and 0x7d33d6 have zero in-edges; all emitted files are LF only with zero CR and zero backticks.
No gamemd launch, no whole-text detail disassembly, no gate or FACT_INDEX edit, no orphan forensic process.

## Verdict

Q1 verdict H2 with a mechanical shared global. Both comparisons decode to cmp dword ptr [0xb782c4], 0 with raw bytes 833dc482b70000. The whole-corpus operand census for 0xb782c4 has exactly three hits: the push at 0x7c9430 and these two comparisons. The whole-corpus operand census for 0xb782c8 has exactly four hits: 0x7d06ca, 0x7d06d2, 0x7d06e2 and 0x7d06e8, all in the free/retry callback path and none inside either strict enclosing body.

The body around 0x7d1059 is 0x7d0f45..0x7d107c, 125 rows and 312 summed bytes, with one direct E8 call to 0x7c9430 at 0x7d0f55 and one 0xb782c4 read at 0x7d1059. The body around 0x7d33d5 is 0x7d3374..0x7d33fc, 54 rows and 137 summed bytes, with zero calls to 0x7c9430, 0x7c9442 or 0x7c946e; its allocation path uses the import call at 0x7d33c9 to dword ptr [0x7e1278]. Neither body writes back to 0xb782c4 or 0xb782c8. Both bodies call 0x7d06e8 after their zero tests, which reads 0xb782c8 and performs an indirect call, so the shared mechanism is a flag and callback gate rather than a shared capacity field. The evidence refutes the shared-allocation-chain reading in H1.

Q2 verdict H2. The strict body of 0x7c9442 is 0x7c9442..0x7c946d, 16 rows and 44 bytes. It begins with cmp dword ptr [esp+4], -0x20, pushes [esp+4] to 0x7c946e at 0x7c9449, tests eax at 0x7c9452, preserves the returned pointer on the success path and calls 0x7d06e8 on the mismatch path before jumping back to 0x7c9449. The bound-failure path zeroes eax and returns NULL. This confirms a size-bounded allocation retry helper. The strict body of 0x7c946e is 0x7c946e..0x7c94bb, 30 rows and 78 bytes, with a small-object path through 0x7cfb13 and a 16-byte-aligned path through dword ptr [0x7e1278], returning the pointer in eax.

The contradicting clause is the multiple-independent-caller claim. Raw-rel32 E8 in-edge counts are 54 for 0x7c9430, 2 for 0x7c9442 from 0x7c8e1d and 0x7c943a, and 1 for 0x7c946e from 0x7c944d inside 0x7c9442 itself. No array index or object construction is visible in either strict body, so the returned-pointer-as-array-element claim is not established by bytes.

## Execution and recomputation

Free executor task 1786, work/cn:hy4flash-free, requested 80 turns, harness-reported 25 turns and 4.57 minutes with no overtime, delivered cardA/evidence.py, result.txt and SUMMARY_A.md, verdict H2. Free executor task 1787, work/cn:hy4flash-free, requested 80 turns, harness-reported 14 turns and 4.47 minutes with no overtime, delivered cardB/evidence.py, result.txt and SUMMARY_B.md, verdict H2. Auditor task 1788, work/cn:hy4flash-free, requested 80 turns, harness-reported 5 turns and 8.55 minutes with overtime note 8.55 minutes against an 8 minute budget, delivered audit/audit.py and audit_out.txt with C1 through C5 PASS after correcting the auditor expectation that comparison addresses themselves must be E8 targets. Both overtime notes for the round are recorded here rather than suppressed.

Lead rule-D script _r301i/lead_recompute.py performs one streaming TSV pass plus bounded PE reads and reports 29 of 29 PASS. It independently covers the 1392706-row census, PE and TSV hashes, four section mappings and byte windows, the three and four exact global-operand censuses, the 54 and 2 and 1 raw-rel32 in-edge counts with all five fake targets zero, the 16-row 44-byte strict body with esp+4, -0x20 and the E8 to 0x7c946e, both comparison bytes, and the known 0x7c97a1 and 0x7d0f55 edges. During development two C5 checks failed solely because the lead expectation string used spaced bytes while the TSV stores unspaced hex; the expectation was corrected against raw measurement before the final 29 of 29 run. No gamemd launch, no whole-text detail disassembly, no orphan process.
