# R297AL Static Binary Evidence - global producer and index accessor census

## Questions and discriminators

Q1: is the write producer of global 0xb0cc1c at 0x6d0081 and unique among direct writes. H1 requires a direct store at that address, exactly one global write in the corpus, a bounded body and a distinct decoded direct in-edge set. H2 requires any contradiction. The distinguishing observation is an operand-token census, raw PE opcode and displacement bytes, ret-bounded body boundaries, and decoded E8/E9 edges rather than token-only edges.

Q2: are table 0xb0cb78 accesses confined to the two tiny accessors 0x6cfd20 write and 0x6cfd30 read. H1 requires only those two bodies plus no other non-trivial body and exact caller enumeration. H2 requires additional non-trivial bodies or contradictory accessors. The distinguishing observation is the full token census with semantic store/load/address classification, the two-byte raw accessor anchors, and the exact decoded caller-site lists.

## Provenance and controls

Binary ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476. Corpus _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e with 1392706 rows, zero malformed rows and zero address-order inversions. Image base 0x400000. Both 0xb0cc1c and 0xb0cb78 are in the uninitialized tail of .data: the initialized mapping ends at 0x87e000, so no file byte exists for either global. Positive byte anchor 0x6cfd20 is 89148d78cbb000. Negative anchor 0x6cfd28 is eight nop bytes. Fake token 0xb0cc1d has zero rows and fake token 0xb0cb79 has zero rows. No whole-.text detail disassembly was used, no gamemd launch occurred and no dynamic claim is made.

## Result A: unique global 0xb0cc1c producer

The corpus contains six operand-token references to 0xb0cc1c: one direct write and five direct reads. The only write is 0x6d0081 with bytes a31cccb000 and operands dword ptr [0xb0cc1c], eax. The five reads are at 0x6d0782, 0x6d10ac, 0x6d143a, 0x6d177b and 0x6d17b8. Raw PE bytes at 0x6d0081 are a3 1c cc b0 00, confirming opcode a3 and displacement 1c cc b0 00.

The write is inside the ret-bounded body starting at 0x6cfe20 and ending at 0x6d024d. The first real instruction at 0x6cfe20 is push ecx, after six preceding nop rows from 0x6cfe1a through 0x6cfe1f. Lead recount gives 389 TSV rows from 0x6cfe20 through 0x6d024d and 1070 inclusive address bytes. The executor and auditor reported 394 rows and 1069 bytes because they used a different nop boundary convention. The body start, the write site, the byte anchor and the direct edges are unchanged, so the unique-producer verdict is unaffected. This discrepancy is recorded rather than silently adopted.

Exact decoded E8 sources into 0x6cfe20 are one at 0x692293. Exact decoded E8 or E9 sources into 0x6d0081 are zero. A token-only non-direct jmp at 0x6d00ba targets 0x6d0081 and is not counted as a direct call edge. The body contains three E8 calls, zero E9 jumps and no other direct write to the global, so it is a larger setup path that publishes the global once rather than a tiny isolated producer.

## Result B: index table 0xb0cb78 accessors and callers

The corpus contains 21 operand-token references to 0xb0cb78. Semantic classification gives one direct indexed store, 14 direct indexed loads, six address materializations and zero other rows. The only semantic store is the write accessor at 0x6cfd20: mov dword ptr [ecx*4 + 0xb0cb78], edx followed by ret, with raw bytes 89148d78cbb000. The read accessor at 0x6cfd30 is mov eax, dword ptr [ecx*4 + 0xb0cb78] followed by ret, with raw bytes 8b048d78cbb000. Both are two-row, eight-byte bodies.

Additional bodies referencing the table are the 0x6cfd40 checker, the 0x6cfd60 scaling body, and non-trivial bodies beginning at 0x6d05c3, 0x6d0680, 0x6d0a20, 0x6d0fd0, 0x6d1200, 0x6d14f0, 0x6d1660, 0x6d1770 and 0x6d17b1. Six mov immediate or lea rows materialize the table base address, but the executor register-disposition check found no in-body memory store through those destination registers. Thus Card B H2 is correct: the two-accessor-only H1 condition is false, while the semantic indexed-store count remains one.

Exact decoded E8 sources are two into 0x6cfd20 at 0x674693 and 0x6746ef, zero into 0x6cfd30, six into 0x6cfd40 at 0x6d088a, 0x6d1470, 0x6d1487, 0x6d149e, 0x6d14b5 and 0x6d14cc, and zero into 0x6cfd60. Operand-token endpoint hits equal each decoded set. Both write-accessor callers lie in body 0x674650 through 0x67471b with 68 rows and no reference to 0xb0c1c0, 0xb0cc1c or 0x6d1770. Four checker callers lie in body 0x6d1200 through 0x6d14ef with 201 rows and all reference both 0xb0c1c0 and 0xb0cc1c. The checker computes [ecx*4+0xb0cb78], rejects indices outside 0 through 0x19, then computes 0xb0c1c0 plus index times 0x60. This is a bounded structure-table index path, not a claim about runtime values.

## Recomputation and audit

Free executor task 1726 wrote _r297al/cardA with verdict H1; it used 17 turns and 380 seconds with no OVERTIME. Free executor task 1727 wrote _r297al/cardB with verdict H2; it used 21 turns and 316 seconds with no OVERTIME. Free auditor task 1728 wrote _r297al/audit with CONFIRMED; it used 15 turns and 255 seconds with no OVERTIME. Per rule D the auditor prose was not accepted directly. Lead script _r297al/lead/lead_ruleD.py independently streams the TSV and seeks the PE, using corrected write-classification and nop-boundary rules; it passes 40 of 40 checks in _r297al/lead/lead_ruleD.txt. Lead adjudication _r297al/lead/adjudicate.txt records the two verdicts and the row-count discrepancy.

No gamemd launch, no dynamic claim, no whole-text detail disassembly, no gate or FACT_INDEX edit, no meta-audit topic and no forensic orphan.
