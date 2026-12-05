# R351 Evidence

## Questions and discriminating observations

Q1 (Card A): at 0x7cda3c, the caller 0x7cd9f5 invokes 0x7c93e8 when [esi] is nonzero. Is 0x7c93e8 a destructor-style release, an alternative initializer, or undecidable? Discriminating observation: exact ret body boundaries, E8 and IAT calls, push operands, branch targets and store rows.

Q2 (Card B): is 0x7cd9f5 the sole static writer into the indexed table family based on 0x87c2a8? Discriminating observation: full-corpus literal references to 0x87c2a8, store-family classification with capstone access flags, the resolved target of 0x7cda38, and fake-address negative controls.

## Corpus and PE identity

TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 physical lines, 0 parse failures. PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, image base 0x400000. Lead recompute _r351/lead/lead_recompute.txt: 48/48 assertions PASS, ALL_LEAD_ASSERTIONS_PASS=True, CR=0.

## Q1 findings (Card A H3; lead correction: function-level H1)

The card stopped at the first ret and examined exact body 0x7c93e8..0x7c9416, 20 rows. That exact body has four direct calls, zero IAT calls and zero store instructions:
- 0x7c93f3 e8fd450000 call 0x7cd9f5 with push 9
- 0x7c93f9 e8bf630000 call 0x7cf7bd with push esi
- 0x7c9406 e8dd630000 call 0x7cf7e8 with push esi, push eax after test eax,eax
- 0x7c940d e844460000 call 0x7cda56 with push 9

Lead recompute extends the static function to the second ret at 0x7c942f. The continuation 0x7c9417..0x7c942f contains a second push 9 plus call 0x7cda56 at 0x7c9419, push esi, push 0, push dword ptr [0xb78b9c], and IAT call 0x7c9428 ff157c127e00 to slot 0x7e127c KERNEL32.dll HeapFree hint 415. The lookup helper 0x7cf7bd..0x7cf7e7 reads globals 0xb78b94 and 0xb78b98, computes a 0x14-byte stride, walks the table, and returns zero on miss via xor eax,eax at 0x7cf7e5. The static call/dataflow pattern supports a destructor-style release at function level. The card H3 verdict is a first-ret scope artifact, not a byte-level contradiction. No claim is made that any branch is taken or that anything is actually freed at runtime.

## Q2 findings (Card B H1)

Full-corpus literal scan for 0x87c2a8 yields exactly four rows:
- 0x7cd991 bea8c28700 mov esi, 0x87c2a8, address-only immediate
- 0x7cd9fc 833c85a8c2870000 cmp dword ptr [eax*4 + 0x87c2a8], 0, read
- 0x7cda04 8d3485a8c28700 lea esi, [eax*4 + 0x87c2a8], address-only
- 0x7cda5c ff3485a8c28700 push dword ptr [eax*4 + 0x87c2a8], read

The store-family and capstone access-flag filter rejects all three literal store-family rows as register-immediate write, flags write and memory read. The sole resolved store into the indexed family is 0x7cda38 893e mov dword ptr [esi], edi inside body 0x7cd9f5..0x7cda55, where esi is established by the 0x7cda04 lea and not redefined before the store. Fake targets 0x87c2a7 and 0x87c2a9 each have zero literal rows. No a3 moffs store to 0x87c2a8 exists.

## Controls and hygiene

All PE and TSV bytes agree at listed instruction addresses. Fake call targets one byte after each real call decode to different mnemonics or operands. Capstone detail decoding of 893e yields a memory write to [esi] with disp 0, not a global constant. All 48 lead assertions pass. No gamemd.exe launch, no whole-text detail disassembly, no dynamic inference, no gate or FACT_INDEX edits, no orphan processes. Free HY4 tasks: 2145 requested 80 turns and used 7; 2146 requested 80 turns and used 42; both succeeded with no OVERTIME.

## Artifacts

- _r351/cardA/evidence.py, result.txt, SUMMARY_A.md
- _r351/cardB/evidence.py, result.txt, SUMMARY_B.md
- _r351/lead/lead_recompute.py, lead_recompute.txt
- _r351/write_four_piece.py
