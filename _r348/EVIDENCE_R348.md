# R348 Evidence - 0x7c9430 producer chain, 0x87c2a8 table indexing, and recomputation

## Scope and questions

R348 continued the static main attack on gamemd.exe. Two independent questions were dispatched as two free HY4 executor cards.

Card A: are 0x7c9430, 0x7cd917, 0x7c93e8 and 0x7c93f5 independent ret-bounded helpers, is 0x7c9430 the static producer for the 0x18-byte object path from 0x7cd9f5, and is 0x7cda32 the only static InitializeCriticalSection call?

Card B: does table 0x87c2a8 have a fixed static index bound, and what is the full reference profile of 0x87c2a8 and guard 0x87c584?

No gamemd.exe launch, no whole-text detail disassembly, no dynamic inference, and no gate or FACT_INDEX edit was performed.

## Dispatch and delivery

- S348-R348-A, task 2136, provider magpie-anthropic, model work/cn:hy4flash-free, requested 80 turns, actual 21 turns, status succeeded, no OVERTIME. Delivered _r348/cardA/evidence.py, result.txt, SUMMARY_A.md. Verdict H3 qualified.
- S348-R348-B, task 2137, provider magpie-anthropic, model work/cn:hy4flash-free, requested 80 turns, actual 25 turns, status succeeded, no OVERTIME. Delivered _r348/cardB/evidence.py, result.txt, SUMMARY_B.md. Verdict H1.
- Wait record: _r348/wait_2136_2137.txt.
- Lead independent recomputation: _r348/lead/lead_recompute.py and _r348/lead/lead_recompute.txt, 79 PASS, 0 FAIL, ALL_LEAD_ASSERTIONS_PASS=True.

## Card A result

- 0x7c9430 body 0x7c9430..0x7c9441, 6 rows, no literal IAT call. The push 0x18 row at 0x7cda0e is followed by 0x7cda10 e81bbaffff call 0x7c9430, so 0x7c9430 is the static producer candidate for the 0x18-byte path from 0x7cd9f5.
- 0x7c943a call 0x7c9442 leads through 0x7c944d call 0x7c946e to the 0x7c94b3 HeapAlloc IAT slot 0x7e1278. HeapAlloc is therefore in a nested body, not in the literal 0x7c9430 body.
- 0x7cd917 body 0x7cd90c..0x7cd93b, 13 rows, one indirect call through non-import slot 0x87c2a0. 0x7c93e8 body 0x7c93e8..0x7c9416, 20 rows, zero indirect calls. 0x7c93f5 is not an instruction row in the corpus.
- The four target windows have zero references to 0xb78b88, 0xb78b90 and 0xb78b98 and zero vtable-like immediate writes.
- Whole-corpus literal-slot import counts: InitializeCriticalSection 10, EnterCriticalSection 35, LeaveCriticalSection 49, HeapAlloc 5. The InitializeCriticalSection source set includes 0x7cda32 and nine other addresses, so 0x7cda32 is not unique and 0x7cd9f5 is not the unique static initializer producer.
- Decoded E8 entry edges: 0x7c9430 has 54, 0x7cd917 has 10, 0x7c93e8 has 172, 0x7c93f5 has 0. Fake targets 0x7c9431, 0x7cd918, 0x7c93e9 and 0x7c93f6 all have 0.
- PE and TSV bytes agree at each real body entry and final ret. No runtime allocation or order claim is made.

## Card B result

- Table 0x87c2a8 has exactly four TSV references: 0x7cd991 bea8c28700 mov esi, 0x87c2a8 as absolute table-base load; 0x7cd9fc 833c85a8c2870000 cmp dword ptr [eax*4 + 0x87c2a8], 0; 0x7cda04 8d3485a8c28700 lea esi, [eax*4 + 0x87c2a8]; 0x7cda5c ff3485a8c28700 push dword ptr [eax*4 + 0x87c2a8].
- Guard 0x87c584 has five references: 0x7c9473, 0x7cf762, 0x7cf778, 0x7d0f9a and 0x7d339b. The write is 0x7cf778 a384c58700 mov dword ptr [0x87c584], eax.
- PE section .data contains both addresses. The dword at 0x87c2a8 is 0x00000000; the dword at 0x87c584 is raw f8030000, little-endian 0x3f8.
- 33 dwords centered on 0x87c2a8 contain none of 0x3f8, 0x3f9 or 0x1000. No instruction references a neighboring dword as a bound.
- 0x7cd9fc uses a ModRM/SIB memory operand with eax index and scale 4, so the index is register-sourced. 0x7c9473 uses an absolute disp32 memory operand, so the limit is loaded from memory, not encoded as an immediate in the compare.
- Fake references 0x87c2a9, 0x87c585, a9c28700 and 85c58700 have 0 hits; fake E8 targets 0x7cd9f6 and 0x7cda57 have 0 edges. Positive controls pass.

## Lead Rule D recomputation

The lead wrote an independent script rather than trusting subagent conclusions. It rehashes both corpora, reparses the whole TSV once, resolves imports from the PE, recomputes ret-bounded bodies, recounts literal IAT slots and E8 edges, checks table and guard references, reads PE dwords and runs all positive and negative controls.

One initial recomputation assertion was corrected after discovering that the nested HeapAlloc edge belongs to the 0x7c946e body reached from 0x7c9442, not to the 0x7c9442 literal body itself. After correction, all 79 assertions pass.

Corpus identity: TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 rows, 0 parse failures; PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, image base 0x400000.

## Four-piece and hygiene

R14_COMMON section 2.635, ledger section §1682, LEAD_LOCK section YO for R348 and STATUS_BOARD R348 were appended with exclusive wx backups in R17_LEAD_BASELINE, old-CR assertions, one-shot writes and readback checks. Board line count is 172, below 300. All five CR invariants remain at expected values. No gamemd launch, no whole-text detail disassembly, no dynamic inference, no orphan evidence process, no gate or FACT_INDEX change.
