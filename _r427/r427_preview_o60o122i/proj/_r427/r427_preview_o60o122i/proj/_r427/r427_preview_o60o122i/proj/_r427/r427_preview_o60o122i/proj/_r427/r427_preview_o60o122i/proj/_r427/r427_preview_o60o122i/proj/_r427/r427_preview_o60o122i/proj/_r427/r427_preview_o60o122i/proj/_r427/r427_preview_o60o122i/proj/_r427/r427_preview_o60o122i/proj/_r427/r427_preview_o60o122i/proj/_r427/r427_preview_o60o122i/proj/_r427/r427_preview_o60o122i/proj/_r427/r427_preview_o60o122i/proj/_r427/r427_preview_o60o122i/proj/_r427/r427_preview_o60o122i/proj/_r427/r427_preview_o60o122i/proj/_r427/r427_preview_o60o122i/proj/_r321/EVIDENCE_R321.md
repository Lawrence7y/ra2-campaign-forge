# R321 EVIDENCE — gamemd.exe static main attack

Target: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
SHA256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
ImageBase 0x400000; .text VA 0x401000 raw 0x1000 virtual size 0x3df38d raw size 0x3e0000.

## Questions and hypotheses

Q1: do the 0x87c584 threshold accessors (getter 0x7cf762, setter 0x7cf768) have any static indirect dispatch route via a module-relative offset table, given that all absolute dword materializations and raw E8/E9 references are zero?
H1: yes, an offset table in .rdata or .data stores a base-relative code offset loaded before an indirect call or jump.
H2: no such table exists; the accessors remain statically unreachable by direct or table-mediated control flow.
Discriminating observation: dword census for base-relative offsets with disassembly of every hit, plus indirect sites with a static preload.

Q2: do the two inbound E8 calls to retry allocator 0x7c9442 at 0x7c8e1d and 0x7c943a belong to one enclosing routine with a shared size argument, or to two independent routines?
H1: one enclosing routine, shared stack frame and argument origin.
H2: two distinct enclosing routines with independent callers and argument origins.
Discriminating observation: nearest prologue and ret boundaries, all E8/E9 xrefs to each recovered entry, and 40-instruction provenance before each call.

## Lead independent recomputation (rule D)

Scripts: _r321/lead/ruleD.py (25 PASS 0 FAIL), _r321/lead/indirect_scan.py (6 PASS 0 FAIL), _r321/lead/caller_chains.py (8 PASS 0 FAIL).
All use disasm_lite or narrow windows; no whole-text detail=True; every script includes positive and negative controls.

Measured anchors:
- getter 0x7cf762 bytes a184c58700c38b44, first instruction mov eax, dword ptr [0x87c584], ret c3 at 0x7cf767.
- setter 0x7cf768 bytes 8b4424043df80300, first mov eax, dword ptr [esp+4], cmp eax, 0x3f8, ret c3 at 0x7cf77e.
- retry body 0x7c9442 bytes 837c2404e07722ff.
- caller1 E8 at 0x7c8e1d bytes e820060000; caller2 E8 at 0x7c943a bytes e803000000.

Raw E8/E9 rel32 xrefs across .text:
- 0x7cf762: none.
- 0x7cf768: none.
- 0x7c9442: exactly 0x7c8e1d and 0x7c943a.
- 0x7c946e: exactly 0x7c944d.
- fake 0x7c9443: none.

Dword census across .text, .rdata, .data:
- absolute 0x7cf768: zero; absolute 0x7cf762: zero; fake absolute 0x7cf769: zero.
- global 0x87c584: five, at 0x7c9475, 0x7cf763, 0x7cf779, 0x7d0f9c, 0x7d339d; fake 0x87c585: zero.
- base-relative 0x3cf768 and 0x3cf762: zero hits.
- base-relative 0xf768: three hits at 0x4c8573, 0x4e3930, 0x553a0d; 0xf762: zero hits. Lead disassembly at each hit shows bytes 68 f7 00 00 00, the encoding of push imm32 0xf7; the four-byte window happens to equal 0x0000f768 but is an instruction operand, not a code-address slot.

Streaming indirect census (disasm_lite, 64KB chunks with overlap): 19339 memory-indirect call or jmp sites. Sites within 0x200 of any 0xf768 slot are 0x4e37a3 call dword ptr [eax+0x28] bytes ff5028, and four IAT calls ff15 a8147e00 or ff15 98147e00 at 0x4e3a08, 0x4e3a13, 0x4e3af2, 0x4e3b06. None is an offset-table dispatch to either accessor. This is independent support for Q1 H2, though the 0xf768 hits are ordinary immediates rather than proven code-address slots.

Caller-chain independent recovery:
- call site 0x7c8e1d is preceded by ret c3 at 0x7c8e16, then a short block 0x7c8e17 push 1, 0x7c8e19 push dword ptr [esp+8], 0x7c8e1d call 0x7c9442, with next ret at 0x7c8e24.
- call site 0x7c943a follows a block at 0x7c9430 push dword ptr [0xb782c4], 0x7c9436 push dword ptr [esp+8], 0x7c943a call 0x7c9442.
- recovered enclosing entries are 0x7c8df0 and 0x7c93e8, distinct.
- raw E8/E9 xrefs to 0x7c8df0: 12 raw matches, 11 capstone-validated callers. To 0x7c93e8: 172 raw matches, 141 validated callers. The lead raw-only recompute independently reproduced 12 and 172; the difference is unaligned false positives that capstone removes. Fake entry 0x7c8d81: zero. Caller sets are disjoint.
- global 0xb782c4 lies in the zero-initialized tail of .data (virtual size 0x367be4, raw size 0x6c000); it has no on-disk raw offset, so absence of a stored dword is expected, not an executor error.

## Executor cards

Free executor 1907, task R321A, 80 requested rounds, 7 actual turns, 3.03 min, no overtime, delivered evidence.py, evidence.json, run_output.txt. Result H2: 0 flagged base-relative code slots (.text 26435 slots, .rdata 16137, .data 19013), 2935 indirect sites of which 78 have a static preload, and zero raw xrefs to either accessor. Positive controls passed; fake 0x7cf769, fake 0x3cf769 and fake 0x87c585 all absent.

Free executor 1908, task R321B, 80 requested rounds, 18 actual turns, 3.00 min, no overtime, delivered evidence.py, evidence.json, run_output.txt. Result H2: call sites 0x7c8e1d and 0x7c943a belong to distinct routines 0x7c8df0 and 0x7c93e8, with independent callers and argument provenance. Seven controls POS1 through NEG2 all PASS.

Free auditor 1909, task R321AUD, was dispatched with 80 requested rounds. It produced evidence.py, evidence.json and run_output.txt in _r321/audit/ and reported all seven of its own controls PASS. Its verdicts were R321A_H2 DISAGREE and R321B_H2 AGREE. The DISAGREE cited direct_xrefs 0, absolute_or_rva_slots 0, module_relative_hits 3 and unclassified_windows 12.

Lead rule-D adjudication of the auditor DISAGREE: the auditor itself states that the three module-relative hits at 0x4c8573, 0x4e3930 and 0x553a0d are push-immediate false positives, and its own executor_errors field says so verbatim. Its 12 initial REVIEW windows, later refined to 3 by the auditor, are the same three hits decoded from four different starting offsets, including deliberately misaligned decodes such as 0x4e3931, 0x4e3932 and 0x4e3933 that produce nonsense instructions; only the correctly aligned decode at each hit is meaningful, and there the bytes are 68 f7 00 00 00, the encoding of push imm32 0xf7. The auditor predicate push_immediate is false on those windows because it failed to recognize this encoding, a script defect rather than contrary evidence. The auditor did not write AUDIT.md before the lead closed the round; its evidence.json and run_output.txt are complete with seven controls PASS and an explicit verdict, but the auditor kept re-running its script to refine a push-immediate predicate that already had its answer, so the lead terminated the wait command after 334 s to avoid further budget burn; the harness cancels the remaining auditor session at parent close. The auditor's own executor_errors field explicitly calls the three module-relative hits push-immediate false positives. Independent lead recomputation in _r321/lead/audit_check.py reproduced all 30 auditor-claimed anchor, token, xref, census, window, boundary and global-slot quantities with 30 PASS 0 FAIL. Therefore the lead verdict remains Q1 H2; the auditor DISAGREE is a predicate artifact and is not sustained. The auditor AGREE on Q2 is sustained, with the note that its entry-xref counts 12 and 172 are raw counts while card B's capstone-validated counts are 11 and 141; both show two distinct routines with disjoint caller sets.

## Lead independent recomputation of the 78 static-preload indirect sites

From R321A evidence.json, 78 of 2935 indirect sites carry a static preload. Their preloads contain only 14 distinct static values, all IAT import slots such as 0x7e120c loading 0x40f834 and 0x7e11e8 loading 0x40f8d8. A direct comparison against the target set {0x7cf762, 0x7cf768, 0x3cf762, 0x3cf768, 0xf762, 0xf768, 0x87c584} yields zero matches. This independently confirms Q1 H2 without relying on the executor script.

## Verdicts

Q1: H2. No direct E8/E9, no absolute dword slot, no base-relative offset slot, and no static indirect dispatch route to 0x7cf762 or 0x7cf768 was measured. The only nearby indirect sites are IAT or vtable calls unrelated to the threshold globals.

Q2: H2. The two retry allocator callers are two distinct routines with very different caller populations, and their argument provenance differs: one block pushes an extra constant 1, the other pushes the global gate slot 0xb782c4.

No game launch, no dynamic values, no whole-text detail scan, no orphan processes. No FACT_INDEX, gate, or ledger-body change in this round.
