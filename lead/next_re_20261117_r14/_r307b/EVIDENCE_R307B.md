# R307B Static Evidence and Lead Recomputation

Round label: R307B (on-disk next after R307A; harness current_round 302 with prior folder drift).
Mode: static only. No gamemd.exe launch. No whole-text detail disassembly. TSV streamed once per script; PE reads bounded; no orphan processes at closure.

## Questions and discriminating observations

Q1: the 0xb78bc4 table holds 20 dword pointers to stride-0x20 objects (R301/R307A). Do the 17 consumer-side reads share one dominant field-offset profile supporting a uniform object type? Discriminating observation: strict-body field offsets, index scale, call use and zero comparison at every read site; a strict majority profile would support H1, divergence would support H2.

Q2: does the dword array at 0x87c2a8 share an index domain with those 20 objects, or is it unrelated? Discriminating observation: strict-body co-occurrence of b78bc4 and object pointers, index source and bounds, plus caller-level mapping from object VA to array index; a caller-side bound of 0x14 or an address-to-index mapping supports H1, absence supports H2.

## Data baseline (measured)

- _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 rows.
- ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, image base 0x400000.
- out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688, 988 classes.
- PE sections: .text VA 0x401000 rawsize 0x3e0000 ptr 0x1000; .rdata VA 0x7e1000; .data VA 0x812000; .rsrc VA 0xb7a000; .detour VA 0xb93000. Address tokens in the TSV are absolute VAs, not RVAs; file offset = VA - 0x400000 in .text.

## Lead independent rule-D recomputation

Script: _r307b/lead_ruleD.py; output _r307b/lead_ruleD_recompute.txt, 60 check lines plus caller-link addendum. All three hashes and the row count matched. Positive controls: 19 operand rows containing b78bc4, two writers with a3 opcode at 0x7cb365 and 0x7cb37e, four operand rows containing 87c2a8. Negative controls: b78bc5 zero rows, 87c2a9 zero rows. PE anchors decoded at 0x7cd991 be a8 c2 87 00; 0x7cd9fc 83 3c 85 a8 c2 87 00 00; 0x7cda04 8d 34 85 a8 c2 87 00; 0x7cda5c ff 34 85 a8 c2 87 00; 0x7d3419 a1 c4 8b b7 00 8b f7 c1 e6 02 8b 04 06 85 c0 74 41; 0x7d57d8 a1 c4 8b b7 00 ff 34 b0 56 e8 94 5c ff ff. Each anchor matched its TSV byte string.

Q1 result: 14 a1-load readers plus three 8b0d readers counted by the executor as 17. Field profile groups from the lead predicate were: offsets (0x0c) with scale esi*4 at seven sites, offsets (0x0c) without scale at four sites, offsets (0x0c,0x1c) with scale esi*4 at three sites. No profile exceeds half of the reader set, while +0x0c recurs broadly. Verdict H2 on a single identical profile; a common 0x20-byte layout remains supported by the shared stride and +0x0c recurrence.

Q2 strict-body result: at the four sites 0x7cd991, 0x7cd9fc, 0x7cda04, 0x7cda5c the index comes from dword [esi] or stack parameter [ebp+8]; no cmp 0x14, no b78bc4 and no 87bf50 in those four strict bodies. Caller-link addendum: at 0x7cb42c cmp eax,0x14 followed by 0x7cb431 add eax,0x1c and 0x7cb435 call 0x7cd9f5; at 0x7cb44f mov ecx,0x87bf50, 0x7cb458 cmp eax,0x87c1b0, 0x7cb45f sub eax,ecx, 0x7cb461 sar eax,5, 0x7cb464 add eax,0x1c and 0x7cb468 call 0x7cda56. The loop at 0x7cd989 starts esi at 0x87c2a8 and compares up to 0x87c368 with stride 4, giving 48 dword entries. Object index 0..19 maps to table index 28..47 under the caller formula. Verdict H1 on the companion-array interpretation at the caller level; the strict-body-only negative is refined, not preserved as a refutation. No runtime value is inferred.

## Executor and auditor deliveries

- Executor 1839, free HY4, Card A, 30 actual turns against 80 requested per harness wait, no OVERTIME: _r307b/cardA/evidence.py, result.txt, SUMMARY_A.md. Verdict H2 on one dominant field profile. Its 17 read sites split into groups of 6, 4, 3, 3 and 1; offset 0x0c appears at 12 of 17 sites, offset 0x1c at 3. Symbols check found zero vtable or vfunc matches for 0x87bf50 + 0x20*k. result.txt sha256 89bc05c6dac7658da13dabb21947e2c02576e1a9de43532298d019e7a5405f65.
- Executor 1840, free HY4, Card B, 36 actual turns against 80 requested per harness wait, OVERTIME 10.78 min versus 8.0 budget: _r307b/cardB/evidence.py, result.txt, SUMMARY_B.md. Verdict H1 on the companion-array interpretation. It found the 0x87c2a8 span ending at 0x87c364 (48 dword entries), the strict bodies taking the index from [ebp+8] or [esi] with no b78bc4 inside, and the two caller mappings at 0x7cb416 and 0x7cb435 plus the object-VA mapping at 0x7cb44b..0x7cb468. Lead independently re-derived those caller bytes; see the addendum in lead_ruleD_recompute.txt. result CR and backtick counts both zero.
- Auditor 1841, free HY4, 39 turns no OVERTIME: _r307b/audit/audit.py and audit_out.txt. Q1_ANSWER DIVERGENT and Q2_ANSWER SHARED_INDEX_DOMAIN, agreeing with Card A H2 and Card B H1. Its own pass reproduced 19 b78bc4 rows, four 87c2a8 rows, all three hashes, all PE anchors and both controls (positive A 19 of 19, positive B 4 of 4, negative rows zero, gate_all PASS). For Q2 it independently cited the same caller bytes at 0x7cb416 and 0x7cb428. AUDIT.md reports AGREEMENT with both executor summaries; the rule-D conclusions were re-derived by the lead from audit_out.txt.

## Lead rule-D verdict summary

Q1 H2: no single dominant strict field profile; +0x0c recurrence supports a common layout but not a uniform access sequence. Independently PASS from three sources: lead 60-line recomputation, executor 1839, auditor Q1 DIVERGENT.
Q2 H1 at the caller level: the 0x87c2a8 dword array is a companion index table for the 20 stride-0x20 objects, with object index 0..19 mapped to array index 28..47 by a 0x1c offset; no runtime values inferred. Strict bodies alone are insufficient and are explicitly not used as a refutation.

## Closure

Static only; no gamemd.exe launch, no whole-section detail disassembly, no meta-audit, no change to gates or FACT_INDEX. Remaining static gaps: identify what field +0x10 of the 0x20-byte object holds and what the 48-entry table entries are used for at the indirect call sites; reconcile the executor field-use profiles with the lead profile groups under a single published predicate.
