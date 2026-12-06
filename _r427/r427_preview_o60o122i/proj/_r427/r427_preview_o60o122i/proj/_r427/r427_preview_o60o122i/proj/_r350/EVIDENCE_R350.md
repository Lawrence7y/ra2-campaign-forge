# R350 Evidence

## Questions and discriminating observations

Q1 (Card A): inside the ret-bounded body at 0x7cd9f5 that allocates a 0x18-byte object through 0x7c9430 and calls InitializeCriticalSection, what static field layout is written and which stores sit on the allocation-failure path? Discriminating observation: the exact store rows into the allocated object, the test/jne branch association, the IAT call slots, and the presence or absence of a global table store.

Q2 (Card B): what static code writes global callback pointer 0xb782c8, and are the three direct callers of callback body 0x7d06e8 at 0x7c9461, 0x7d1063 and 0x7d33df structurally equivalent? Discriminating observation: the single writer instruction and its source, the E8 edge set into 0x7d06e8, and the exact push/test/branch byte sequences after each call.

## Card transcription correction

The card quoted 0x7cda15 as mov esi,eax (8bf859) and 0x7cda1a as je. Direct PE and TSV bytes show 0x7cda15 is 8bf8 mov edi,eax with pop ecx at 0x7cda17, and 0x7cda1a is 7508 jne to 0x7cda24. Card A reported this correction; lead recompute confirms it independently with a negative control that 0x7cda15 is not 8bf0.

## Corpus identity and controls

TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e; 1392706 physical lines, 0 parse failures. PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476; image base 0x400000. Lead recompute _r350/lead/lead_recompute.txt: 73/73 PASS, ALL_LEAD_ASSERTIONS_PASS=True. Single bounded TSV streaming pass plus single PE parse; no whole-text detail; no gamemd launch; no orphan processes.

## Q1 findings (Card A, verdict H2)

The ret-bounded body spans 0x7cd9f4 through 0x7cda55 inclusive, 38 instruction rows. Allocation is 0x7cda0e push 0x18 then 0x7cda10 call 0x7c9430; the result goes into edi at 0x7cda15 8bf8 mov edi,eax. Allocation test is 0x7cda18 test edi,edi with 0x7cda1a jne 0x7cda24. The failure fallthrough at 0x7cda1c pushes 0x11, calls 0x7cd917, pops ecx and rejoins; it contains no table store. H1 is refuted: the body contains exactly one store into the allocated object, 0x7cda38 893e mov dword ptr [esi],edi at offset 0; there are no stores to esi+4, esi+8, esi+12, esi+16 or esi+20. No store writes global 0x87c2a8 or 0x87c2a0 in the body. References to 0x87c2a8 at 0x7cd9fc and 0x7cda04 are compare and lea address computations indexed by eax*4; 0x87c2a0 appears only as an IAT slot at 0x7cd933 outside the body. The two IAT calls in the body are 0x7cda32 slot 0x7e11f4 KERNEL32.dll InitializeCriticalSection hint 426 and 0x7cda4d slot 0x7e11e8 KERNEL32.dll EnterCriticalSection hint 102. The store at 0x7cda38 is on the [esi]==0 fallthrough after InitializeCriticalSection, not on the allocation-failure path. Verdict H2.

## Q2 findings (Card B, verdict H2)

Global 0xb782c8 has exactly four corpus references: reads at 0x7d06ca, 0x7d06e2 and 0x7d06e8, and one write at 0x7d06d2 a3c882b700 mov dword ptr [0xb782c8],eax. The writer body is 0x7d0681 through 0x7d06e1, 44 inclusive rows. The value stored comes from 0x7d06c6 8b44240c mov eax,[esp+0xc], not from an import-slot address loaded into eax; there is no IAT call in the writer body. H1 import-slot source is refuted.

Three decoded E8 edges target callback 0x7d06e8: 0x7c9461, 0x7d1063 and 0x7d33df. Their containing inclusive body row counts, corrected by lead recompute to the contiguous TSV row convention, are 16 for 0x7c9442..0x7c946d, 125 for 0x7d0f45..0x7d107c, and 54 for 0x7d3374..0x7d33fc; Card B reported 17, 126 and 55 by counting one nonexistent contiguous address each. Every caller has one immediate push before the call and test eax,eax immediately after, but result handling bytes differ: 85c0;59;75de for 0x7c9461, 85c0;59;0f8504ffffff for 0x7d1063, and 85c0;59;7414 for 0x7d33df. Bodies are not byte-identical and result handling sequences are all distinct. Verdict H2.

## Lead correction ledger

- Card A card-body transcription corrected: 0x7cda15 is mov edi,eax; 0x7cda1a is jne, not je.
- Card B caller body row counts corrected from 17/126/55 to measured 16/125/54 inclusive contiguous rows; conclusion unchanged because push/test/branch bytes and body boundaries all recompute identically.
- All 73 lead assertions pass after corrections; no substantive card conclusion was overturned.

## Artifacts

- _r350/cardA/evidence.py, result.txt, SUMMARY_A.md
- _r350/cardB/evidence.py, result.txt, SUMMARY_B.md
- _r350/lead/lead_recompute.py, lead_recompute.txt
- _r350/wait_2142_2143.txt
