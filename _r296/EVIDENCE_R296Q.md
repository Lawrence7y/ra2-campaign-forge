# R296Q evidence: 0x7e5bc4 vptr installation bodies and 0x7e5c24 RTTI identity

Round: R296. Static main attack on gamemd.exe vtable construction. Corpus: _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, rows 1392706. PE: ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, ImageBase 0x400000. Symbols: out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688, 988 classes. No gamemd launch, no whole-text detail disassembly, no gate or FACT_INDEX edits, no orphan processes.

## Game question and discriminating observation

Question: R296AC established that vtable head 0x7e5bc4 has 13 immediate-to-memory stores and no bulk template copies, and that its slot0 body 0x49ee10 writes 0x7e5c24 into dword ptr [esi] instead of the head. Two questions remained: (1) do the 13 stores to 0x7e5bc4 collapse into a few constructor-shaped bodies with direct callers, and (2) is 0x7e5c24 a derived-class vtable whose slot0 confirms an override interpretation?

Discriminating observation: if the 13 stores span many bodies with mixed this-register handling and mixed destination classes, they are not a single constructor family; zero direct e8 calls to their entries would mean no decoded caller invokes them directly. If 0x7e5c24 is a canonical vtable with a slot0 distinct from 0x49ee10, the store is a vptr install to a different class; the RTTI base/derived relation decides whether it is an override or a base-class install.

## Card A results (task 1629, hy4flash-free, 25 turns, 285 s)

Verdict H2. The 13 operand hits on 0x7e5bc4 are at 49df1d, 49e134, 5a65ba, 5a8376, 626423, 6267f8, 6269e4, 626b06, 626caa, 626de6, 62706d, 62719f, 697355. Fake controls 0x7e5bc5 and 0x7e5bc3 are zero hits. Using nearest preceding ret or retf plus one and next ret as boundaries, the 13 stores span 12 distinct ret-bounded bodies: one body at 0x49db6a contains two stores, the other eleven contain one each.

Destination classes: 8 stores to dword ptr [esi], 2 to dword ptr [eax], 2 to dword ptr [esp + offset], 1 to dword ptr [ebp + 0x2914]. Store opcodes: c706 8, c700 2, c744 2, c785 1. Only the B01 body at 0x49db6a has push esi among its first four rows; none has mov esi, ecx in its first four rows. All 12 body entries and their plus-one fake entries have zero direct e8 call hits in the decoded corpus. PE bytes at all 13 anchors match the TSV bytes; the 10 c706 and c700 anchors decode immediate 0x7e5bc4, and all plus-one controls differ.

Caveats accepted into the record: Card A row_count fields count emitted rows, not the full ret-bounded span, so they are not body sizes. The zero-caller finding has no positive control for the call detector, so it is a negative-only observation. Card A SUMMARY prose says c706=9; the primary result.txt per-body counts sum to 8, which is the value independently measured.

## Card B results (task 1630, hy4flash-free, 12 turns, 341 s)

Verdict H1. symbols.json contains two canonical classes at the relevant vtables: 0x7e5bc4 is ?$DynamicVectorClass@PAD with type descriptor 0x81f260, COL 0x7ff560, seven virtuals 0x49ee10, 0x49ea30, 0x49ea70, 0x49e950, 0x49eb20, 0x49e980, 0x49e9a0 and bases including ?$VectorClass@PAD. 0x7e5c24 is ?$VectorClass@PAD with type descriptor 0x81f240, COL 0x7ff628, seven virtuals 0x49efa0, 0x49ea30, 0x49ee60, 0x49ef10, 0x49ef40, 0x49ef80, 0x49e9a0.

Bounded PE reads confirm both canonical RTTI chains: COL signature dword0 is zero and dword3 at plus 12 equals the JSON type descriptor; the x86 MSVC inline name at type descriptor plus 8 reads .?AV?$DynamicVectorClass@PAD@@ for 0x81f260 and .?AV?$VectorClass@PAD@@ for 0x81f240. The vtable at 0x7e5bc4 reproduces the seven JSON virtuals as LE32 dwords, and the plus-one control at 0x7e5bc5 gives a shifted pattern. Slot0 at 0x7e5c24 is 0x49efa0, distinct from 0x49ee10. Whole-TSV census: 0x7e5c24 six hits including the positive control at 0x49ee16; 0x7ff560 and 0x81f260 zero; fake controls 0x7e5c25, 0x7ff561, 0x81f261 zero.

Semantic correction: the store at 0x49ee16 writes 0x7e5c24, which is the vtable of ?$VectorClass@PAD, the base of ?$DynamicVectorClass@PAD. Therefore the store is a base-class vptr install, not a derived-class vptr override. The card H1 conditions are still satisfied because they only require canonical vtable identity and a distinct slot0.

## Lead rule-D recomputation

Lead wrote an independent script _r296/lead/lead_recompute.py and output _r296/lead/lead_recompute.txt. It measured 74/77 initially; all three residual failures were lead script classifier bugs, not executor errors: c744 and c785 instructions are longer than six bytes, so the PE prefix comparison needed a longer bounded read. After correction it reports 77/77 PASS, independently confirming both TSV and PE hashes, 1392706 rows, all 13 store addresses, 12 body entries, destination and opcode distributions, zero direct callers to all 12 entries and plus-one controls, all 13 PE byte anchors, both symbols.json class records, both RTTI chains, both vtable slot sets, distinct slot0, TSV census counts and the positive control. Verdicts recomputed from data: A H2, B H1.

## Cross-family audit

Auditor task 1631, deepseek-v4.1-flash, 21 turns, 445 s, no OVERTIME. Artifact _r296/audit/audit_out.txt, 7051 bytes, 29 lines, CR 0, backticks 0. P1 through P10 all PASS, including independent recomputation of result file payload hashes, body boundaries, opcode counts, call censuses, PE anchors and immediates, JSON records, RTTI chains and scope discipline. The auditor independently flagged the same two caveats as lead: Card A row_count is emitted rows not body size, and the direct-call detector lacks a positive control. It also independently flagged that derived-vptr override is inverted relative to the real base relation. All audit conclusions were re-derived in the lead 77-check script before acceptance. One auditor TSV reread command exceeded the foreground time limit and its exact child PID was terminated; no orphan remains.

## Deliverable summary

New static facts: the 13 immediate stores of 0x7e5bc4 span 12 distinct ret-bounded bodies with mixed this-register handling and mixed destination classes, so they are not one constructor family; zero direct e8 callers exist for all 12 entries in the decoded corpus, with the no-positive-control caveat. 0x7e5c24 is the canonical vtable of ?$VectorClass@PAD, base of ?$DynamicVectorClass@PAD, with slot0 0x49efa0; the store at 0x49ee16 installs a base-class vptr inside the 0x49ee10 body. Both canonical RTTI chains are confirmed by PE bytes. All numeric facts are fully lead-recomputed.
