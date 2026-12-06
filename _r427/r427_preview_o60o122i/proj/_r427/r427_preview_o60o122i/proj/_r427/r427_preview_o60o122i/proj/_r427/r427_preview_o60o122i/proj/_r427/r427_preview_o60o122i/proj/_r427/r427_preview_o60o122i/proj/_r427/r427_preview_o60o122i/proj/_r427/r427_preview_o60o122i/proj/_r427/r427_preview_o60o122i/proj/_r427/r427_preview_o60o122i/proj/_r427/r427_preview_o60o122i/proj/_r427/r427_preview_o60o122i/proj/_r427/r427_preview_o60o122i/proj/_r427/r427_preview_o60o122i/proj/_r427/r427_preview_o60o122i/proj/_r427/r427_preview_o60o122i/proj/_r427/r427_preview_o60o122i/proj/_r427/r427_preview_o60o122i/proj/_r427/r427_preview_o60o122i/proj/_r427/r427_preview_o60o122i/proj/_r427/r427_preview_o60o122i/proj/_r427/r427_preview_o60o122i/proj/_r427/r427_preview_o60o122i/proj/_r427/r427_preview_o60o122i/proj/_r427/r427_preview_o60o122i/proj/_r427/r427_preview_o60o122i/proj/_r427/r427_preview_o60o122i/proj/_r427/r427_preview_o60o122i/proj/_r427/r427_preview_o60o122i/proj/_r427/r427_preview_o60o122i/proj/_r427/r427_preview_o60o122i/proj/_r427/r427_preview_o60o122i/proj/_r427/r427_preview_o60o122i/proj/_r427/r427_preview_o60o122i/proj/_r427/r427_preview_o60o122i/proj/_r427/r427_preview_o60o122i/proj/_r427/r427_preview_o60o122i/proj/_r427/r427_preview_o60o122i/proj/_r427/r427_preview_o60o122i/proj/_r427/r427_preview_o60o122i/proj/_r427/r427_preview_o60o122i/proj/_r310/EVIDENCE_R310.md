# R310 Static Evidence: lifecycle wrapper chain and reserved-slot target identity

Round R310. All numbers below were measured from decoded TSV rows and bounded PE byte reads. No game launch, no whole-text detail disassembly, no dynamic values and no gate or FACT_INDEX modification.

## Questions and distinguishing observations

Q1: are 0x7cd960 and 0x7cd989 two phases of one lifecycle wrapper chain, or unrelated entry points? Distinguishing observation: global direct-call xrefs to each helper and to their enclosing wrappers, plus the shared sentinel 0x87c7a8 sequence inside the strict bodies.

Q2: do the four reserved-slot dwords of the 0x87c2a8 array identify the second table installed at object field +0x50 by the lifecycle body? Distinguishing observation: the exact little-endian dwords at 0x87c2ac, 0x87c2cc, 0x87c2dc and 0x87c2ec, the second-table base 0x87cb20 written at 0x7d13fc, and token-boundary operand hits for both sets.

Predicate note for Q2: H2 means the four slot dwords neither equal nor address the +0x50 second-table base under the published token and range test. It does not claim that the slots are dead, and it does not infer any runtime value.

## Corpus anchors

- _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 rows.
- ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
- out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.
- All three hashes and the row count reproduced by lead and all three subagents.

## Q1 verdict H1, lead rule-D

Direct-call xref predicate: a decoded row with mnemonic call and an operand exactly equal to the named hex address.

- 0x7cd960: 1 xref, from 0x7d1387.
- 0x7cd989: 1 xref, from 0x7d13da.
- 0x7d1386: 1 xref, from 0x7cd87a.
- 0x7d13da: 0 direct xrefs.
- 0x7d13f8: 2 xrefs, from 0x7d13bf and 0x7d144a.
- 0x7d140b: 18 xrefs, starting with 0x7c9cce, 0x7cb49d, 0x7cb4aa, 0x7cb915 and ending with 0x7dc223, 0x7dc22e.
- Fake target 0x7d1387: 0 direct xrefs.

Strict body of 0x7d1386 has 32 rows from 0x7d1386 through the ret at 0x7d13d9. Key rows: 0x7d1387 call 0x7cd960; 0x7d1395 mov [0x87c7a8],eax; 0x7d13ae push [0x87c7a8]; 0x7d13bf call 0x7d13f8; 0x7d13c5 indirect call through [0x7e11d0]. Small body at 0x7d13da has 8 rows through the ret at 0x7d13f7: 0x7d13da call 0x7cd989; 0x7d13df mov eax,[0x87c7a8]; 0x7d13ea indirect call through [0x7e1348]; 0x7d13f0 or [0x87c7a8],0xffffffff. The only direct caller of 0x7d1386 is 0x7cd87a, inside the standard-frame function beginning at 0x7cd80f.

Global sentinel census has exactly 8 rows: 0x7d1395, 0x7d13ae, 0x7d13df, 0x7d13f0, 0x7d1413, 0x7d1439, 0x7d1472 and 0x7d1504. The first four join phase A and phase B under strict bodies; the remaining four occur in the reader and destructor-style bodies. Q1 H1 is accepted under the published predicate.

## Q2 verdict H2, lead rule-D

Reserved-slot dwords from bounded PE reads at file offsets 0x47c2ac, 0x47c2cc, 0x47c2dc and 0x47c2ec are 0x00b78238, 0x00b78268, 0x00b78280 and 0x00b78250. Token-boundary census over the decoded TSV produced 0 hits for each of b78238, b78268, b78280 and b78250.

The second-table base 0x87cb20 has exactly 3 decoded operand rows:
- 0x7d13fc mov dword ptr [eax+0x50],0x87cb20.
- 0x7d14ed cmp eax,0x87cb20, after loading [esi+0x50] at 0x7d14ea.
- 0x7d4888 mov edi,0x87cb20, followed by cmp [esi+0x50],edi at 0x7d488d and a copy-on-write replacement sequence.

Strict body 0x7d13f8..0x7d140a has 4 rows: the +0x50 write, the +0x14 write of 1 at 0x7d1403, and the ret. Under the published identity predicate the four reserved dwords are not the +0x50 second table. Q2 H2 is accepted; this is not a runtime or table-semantics claim.

## PE byte anchors

File offset equals RVA plus PointerToRawData for the containing section.

- 0x7cd87a, off 0x3cd87a: e8073b000085c075086a10e8b2000000.
- 0x7d1386, off 0x3d1386: 56e8d4c5ffffff1530137e0083f8ffa3.
- 0x7d13da, off 0x3d13da: e8aac5ffffa1a8c7870083f8ff740e50.
- 0x7d13fc, off 0x3d13fc: c7405020cb8700c7401401000000c356.
- 0x7d1403, off 0x3d1403: c7401401000000c35657ff1500127e00.
- 0x7d4888, off 0x3d4888: bf20cb8700397e507527ff35a0cb8700.
- 0x87c2ac/off 0x47c2ac: 3882b700. 0x87c2cc/off 0x47c2cc: 6882b700. 0x87c2dc/off 0x47c2dc: 8082b700. 0x87c2ec/off 0x47c2ec: 5082b700.
- 0x87cb20, off 0x47cb20: 050000c00b000000000000001d0000c0.

## Controls

- Positive Q1: call e8073b0000 at 0x7cd87a targets 0x7d1386; the 0x7d1387 and 0x7d13da xrefs exist; PASS.
- Negative Q1: fake target 0x7d1387 has zero direct call xrefs; PASS.
- Positive Q2: both 0x7d13fc +0x50 and 0x7d1403 +0x14 writes exist in the 4-row strict body; PASS.
- Negative Q2: fake tokens b78239 and 87cb21 have zero operand hits; PASS.
- All PE byte anchors above match the TSV byte columns at computed file offsets.
- Lead rule-D output: _r310/lead/ruleD_recompute.txt. Its LF_ONLY self check initially reported FAIL because the script contained literal source tokens for CR and backtick; after replacing those literals with byte-array expressions the same check reports PASS. No deliverable ever contained CR or backticks.
- Raw subagent outputs under _r310/cardA, _r310/cardB, _r310/audit and _r310/raw_wait_all.json are LF only with zero CR; the raw wait JSON contains backticks copied verbatim from agent text and is not a deliverable evidence file.

## Authoritative task accounting

- Task 1851, free executor, succeeded, 22 turns, 2.47 min, budget 8.0 min, no overtime.
- Task 1852, free executor, succeeded, 21 turns, 2.70 min, budget 8.0 min, no overtime.
- Task 1853, free auditor, succeeded, 23 turns, 3.77 min, budget 8.0 min, no overtime.

Card A verdict H1 and Card B verdict H2 agree with lead. Auditor found that Card A listed 14 callers of 0x7d140b while lead and auditor find 18; the four omitted rows 0x7c9cce, 0x7cb49d, 0x7cb4aa and 0x7cb915 are real direct call xrefs. This correction does not change Q1. Card B turn count was not exposed in its summary, so only the authoritative wait number is used.

## Scope

No gamemd.exe launch, no Win32 or DirectDraw injection, no runtime values, no whole-text detail disassembly, no orphan process, no gate or FACT_INDEX change. Four-piece sections 2.556, 1606, WW and the R310 board record were appended with wx backups, old sha256 and CR assertions, single writes and readback verification.
