# R296AC evidence: third vtable slot0 body shape and vptr installation census

Round: R296 (main attack: static gamemd.exe vtable construction paths). Corpus: _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 rows. PE: ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, ImageBase 0x400000. No gamemd launch, no whole-text detail disassembly, no gate or FACT_INDEX edits, no orphan processes.

## Game question and discriminating observation

Question: R296AB bound three MSVC vtables by canonical RTTI: 0x7e5b88 Blitter slot0 0x499cc0, 0x7e5ba0 RLEBlitter slot0 0x499da0, and 0x7e5bc4 DynamicVectorClass char pointer slot0 0x49ee10. The first two slot0 entries are interior entries of c706 writer bodies that store the vtable head into dword ptr [esi] and conditionally call shared helper 0x7c8b3d. Does the third slot0 body have the same shape, and are the three vtable heads installed as bulk-copy templates or by per-object single-slot writes?

Discriminating observation: if the third slot0 entry is a sibling constructor body, it should be an interior entry after a c706 store of 0x7e5bc4 with a conditional helper call. If heads are bulk-copy templates, whole-TSV census should show the head addresses as copy sources or in rep movsd predecessor windows. A distinct body shape plus zero copy-source references refutes both sibling-shape and template-copy readings.

## Results

Card A verdict H2. The ret-bounded body around 0x49ee10 is 0x49ee06..0x49ee56, 34 rows. Address 0x49ee10 is the function entry push esi, not an interior entry. The only c706 store in that body is at 0x49ee16, bytes c706245c7e00, storing 0x7e5c24 into dword ptr [esi]; no store of 0x7e5bc4 occurs anywhere in the body. The body calls shared helper 0x7c8b3d twice, at 0x49ee28 and 0x49ee4b, under two separate conditional branches. The Blitter and RLEBlitter control bodies still match the prior family shape. Whole-TSV direct e8 call census is zero for 0x49ee10, 0x499cc0, 0x499da0 and fake controls 0x49ee11, 0x499cc1, so all three slot0 entries are reached only through vtable dispatch in the decoded corpus. The third vtable constructor is a distinct shape even though its slot0 is 0x49ee10.

Card B verdict H1. Exact-token census: 0x7e5b88 total 58, all c706 stores to dword ptr [esi]; 0x7e5ba0 total 52, all c706 stores to dword ptr [esi]; 0x7e5bc4 total 13, split 8 c706 stores to [esi], 2 c700 stores to [eax], 2 c744 stack stores and 1 c785 store. All 123 head references are immediate-to-memory stores with the head token in the destination operand; zero source-operand reads, zero other-read and zero unknown classifications. Fake controls 0x7e5b89, 0x7e5ba1, 0x7e5bc5 all zero. Every rep movsd row in the corpus was examined: 1482 rows, with a 12-row predecessor window each; zero windows contain any head token or any head as a load source. Helper 0x7c8b3d has 4498 exact-token hits, thunk 0x4c9150 has zero operand hits, fake controls 0x7c8b3e and 0x4c9151 zero. PE slot0 LE32 values are 0x499cc0, 0x499da0 and 0x49ee10 at the three heads; 0x4c9150 begins 33c0c39090909090; plus-one byte windows differ at all four anchors. The decoded installation path is per-object single-slot vptr write, not bulk template copy.

## Lead rule-D recomputation

Lead wrote an independent script _r296ac/lead/lead_recompute.py, output _r296ac/lead/lead_recompute.txt, 25 of 25 checks PASS. It asserts both hashes and row count, all three PE slot0 dwords and thunk bytes, exact per-head totals and store classes, zero source reads, zero fake controls, zero direct e8 calls to all slot0 entries, 4498 helper hits and zero thunk operand hits, 1482 rep movsd rows with zero head windows, the third body bounds 0x49ee03 to 0x49ee56, its 34-row count, push esi entry, store of 0x7e5c24 and absence of 0x7e5bc4, exactly two helper calls, and artifact hygiene. The two conclusions are compatible: the third constructor is distinct and no head is bulk copied.

One lead recompute bug was found and fixed before acceptance: an initial source-operand classifier treated the immediate value in mov dword ptr [esi], 0x7e5b88 as a source register read; corrected classification distinguishes immediate store values from genuine register or memory source reads.

## Executor cards

Card A: task 1625, hy4flash-free, 80 requested, 19 turns, 305 s, no OVERTIME. Artifacts _r296ac/cardA/evidence.py, result.txt sha256 5303009d265b58c850143859863bb6c1a2054dad6f350321c93eb80391d60601, SUMMARY_A.md. VERDICT_A=H2.

Card B: task 1626, hy4flash-free, 80 requested, 22 turns, 327 s, no OVERTIME. Artifacts _r296ac/cardB/evidence.py, result.txt, SUMMARY_B.md. VERDICT_B=H1.

## Cross-family audit

Auditor: task 1627, deepseek-v4.1-flash, 50 requested, 20 turns, 260 s, no OVERTIME. Artifact _r296ac/audit/audit_out.txt, LF-only, zero CR, zero backticks. P1 through P10 all PASS, including independent recomputation of result-file payload hashes, body bounds, control bodies, per-head census, 1482 rep movsd scan, PE anchors, mutual consistency of H1 and H2, scope discipline and artifact hygiene. All audit conclusions were re-derived by lead in the 25-check script above before acceptance.

## Gate and invariants

Gate recheck before append: cd lead/next_re_20261117_r14 && python3 check_disc.py, rc=1, 2 FAIL: C16 hollowed sections 348 (13706, 13708) and 350 (12664, 12676); C16b unpinned 83, up from 82 at R296AB. C16d floor-table pin 73e67ae6616d9bb8 OK. C11b note unchanged: 12 declared ids, all never FAIL. No gate or FACT_INDEX edits were made.

## Deliverable summary

New static facts: the DynamicVectorClass char pointer vtable 0x7e5bc4 has a distinct slot0 constructor shape, 0x49ee10 as function entry rather than a c706-interior entry, and its only c706 store in that body writes 0x7e5c24. All three vtable heads are installed exclusively by per-object single-slot immediate stores, with zero bulk template copy evidence across all 1482 decoded rep movsd sites. All slot0 entries have zero direct e8 calls and are dispatch-only in the decoded corpus. Numeric facts are fully lead-recomputed.
