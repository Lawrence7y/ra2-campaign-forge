# R311 Auditor: caller families and destructor body

role=auditor family=hy4 model=work/cn:hy4flash-free
static-only, no game launch; single streaming pass over insn.tsv; no executor counts trusted

## Verdicts

| claim | verdict | measured | reasoning |
| --- | --- | --- | --- |
| A1 | PASS | direct call xrefs=18; four disputed present=yes | Single-pass recomputation with operand exactly 0x7d140b and mnemonic call found 18 rows, and all four disputed addresses are among them. |
| A2 | PASS | starts=16; lifecycle=1; other=15; 0x7d482c write_+0x50=1 write_0x87cb20=1 | Recomputed nearest-earlier-ret-plus-one starts and strict-body counters: 16 starts, 1 lifecycle-linked (0x7d482c only, with both +0x50 and 0x87cb20 writes), 15 other with every lifecycle counter zero. |
| B1 | PASS | call=0; jmp=0; token=0 | Token-delimited single pass found no row whose operand contains 0x7d1472 as a token, hence neither call nor jmp xrefs. |
| B2 | PASS | body_rows=62; sentinel_rows=2; slots=2; cmp+0x50/0x87cb20 at 0x7d14ed=yes | Strict body from 0x7d1472 to first ret has 62 rows, reads 0x87c7a8 at entry, pushes it at 0x7d1504 before call [0x7e12ac], calls [0x7e12b8] at 0x7d148a and compares [esi+0x50] with 0x87cb20 at 0x7d14ed. |

Executor verdicts: Card A H2 (multiple static families); Card B H1 (static connection to sentinel lifecycle).

## Corpus hashes and row count

- insn.tsv: actual=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e expected=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e match=YES
- gamemd.exe: actual=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 expected=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 match=YES
- symbols.json: actual=4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 expected=4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 match=YES
- all_hashes=PASS; TSV_ROWS=1392706; TSV_BAD_ROWS=0

## A1: direct call xrefs to 0x7d140b

| line | addr | bytes | enclosing_start |
| --- | --- | --- | --- |
| 1359230 | 0x7c9cce | e838770000 | 0x7c9cc2 |
| 1361663 | 0x7cb49d | e8695f0000 | 0x7cb49d |
| 1361667 | 0x7cb4aa | e85c5f0000 | 0x7cb4aa |
| 1362143 | 0x7cb915 | e8f15a0000 | 0x7cb911 |
| 1364778 | 0x7cd4a5 | e8613f0000 | 0x7cd460 |
| 1370821 | 0x7d168e | e878fdffff | 0x7d168e |
| 1370824 | 0x7d1697 | e86ffdffff | 0x7d1697 |
| 1375334 | 0x7d4881 | e885cbffff | 0x7d482c |
| 1375506 | 0x7d4a6e | e898c9ffff | 0x7d4a10 |
| 1375634 | 0x7d4bcf | e837c8ffff | 0x7d4bcf |
| 1375637 | 0x7d4bd8 | e82ec8ffff | 0x7d4bd8 |
| 1376240 | 0x7d52c3 | e843c1ffff | 0x7d52b8 |
| 1376730 | 0x7d5802 | e804bcffff | 0x7d57fe |
| 1376834 | 0x7d58f6 | e810bbffff | 0x7d58f0 |
| 1386661 | 0x7dc1ec | e81a52ffff | 0x7dc1c2 |
| 1386665 | 0x7dc1fd | e80952ffff | 0x7dc1c2 |
| 1386677 | 0x7dc223 | e8e351ffff | 0x7dc20e |
| 1386680 | 0x7dc22e | e8d851ffff | 0x7dc20e |

Four disputed xrefs explicit:
- 0x7c9cce bytes=e838770000 enclosing_start=0x7c9cc2 line=1359230
- 0x7cb49d bytes=e8695f0000 enclosing_start=0x7cb49d line=1361663
- 0x7cb4aa bytes=e85c5f0000 enclosing_start=0x7cb4aa line=1361667
- 0x7cb915 bytes=e8f15a0000 enclosing_start=0x7cb911 line=1362143

## A2: enclosing strict-body classification

| start | xref_rows | sentinel | call_7d1386 | call_7d13da | write_+0x50 | write_0x87cb20 | class | body_rows | body_end |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 0x7c9cc2 | 0x7c9cce | 0 | 0 | 0 | 0 | 0 | other | 78 | 0x7c9d65 |
| 0x7cb49d | 0x7cb49d | 0 | 0 | 0 | 0 | 0 | other | 4 | 0x7cb4a9 |
| 0x7cb4aa | 0x7cb4aa | 0 | 0 | 0 | 0 | 0 | other | 9 | 0x7cb4cb |
| 0x7cb911 | 0x7cb915 | 0 | 0 | 0 | 0 | 0 | other | 73 | 0x7cb9b7 |
| 0x7cd460 | 0x7cd4a5 | 0 | 0 | 0 | 0 | 0 | other | 56 | 0x7cd4dd |
| 0x7d168e | 0x7d168e | 0 | 0 | 0 | 0 | 0 | other | 3 | 0x7d1696 |
| 0x7d1697 | 0x7d1697 | 0 | 0 | 0 | 0 | 0 | other | 3 | 0x7d169f |
| 0x7d482c | 0x7d4881 | 0 | 0 | 0 | 1 | 1 | lifecycle-linked | 105 | 0x7d4974 |
| 0x7d4a10 | 0x7d4a6e | 0 | 0 | 0 | 0 | 0 | other | 138 | 0x7d4b91 |
| 0x7d4bcf | 0x7d4bcf | 0 | 0 | 0 | 0 | 0 | other | 3 | 0x7d4bd7 |
| 0x7d4bd8 | 0x7d4bd8 | 0 | 0 | 0 | 0 | 0 | other | 3 | 0x7d4be0 |
| 0x7d52b8 | 0x7d52c3 | 0 | 0 | 0 | 0 | 0 | other | 106 | 0x7d53c1 |
| 0x7d57fe | 0x7d5802 | 0 | 0 | 0 | 0 | 0 | other | 83 | 0x7d58c7 |
| 0x7d58f0 | 0x7d58f6 | 0 | 0 | 0 | 0 | 0 | other | 102 | 0x7d5a2d |
| 0x7dc1c2 | 0x7dc1ec,0x7dc1fd | 0 | 0 | 0 | 0 | 0 | other | 27 | 0x7dc20d |
| 0x7dc20e | 0x7dc223,0x7dc22e | 0 | 0 | 0 | 0 | 0 | other | 35 | 0x7dc27b |

## B1: xrefs and token hits to 0x7d1472

- direct call rows=0; direct jmp rows=0; token rows=0

## B2: strict body 0x7d1472

| addr | bytes | mnemonic | operand |
| --- | --- | --- | --- |
| 0x7d1472 | a1a8c78700 | mov | eax, dword ptr [0x87c7a8] |
| 0x7d1477 | 83f8ff | cmp | eax, -1 |
| 0x7d147a | 0f8491000000 | je | 0x7d1511 |
| 0x7d1480 | 56 | push | esi |
| 0x7d1481 | 8b742408 | mov | esi, dword ptr [esp + 8] |
| 0x7d1485 | 85f6 | test | esi, esi |
| 0x7d1487 | 750d | jne | 0x7d1496 |
| 0x7d1489 | 50 | push | eax |
| 0x7d148a | ff15b8127e00 | call | dword ptr [0x7e12b8] |
| 0x7d1490 | 8bf0 | mov | esi, eax |
| 0x7d1492 | 85f6 | test | esi, esi |
| 0x7d1494 | 746c | je | 0x7d1502 |
| 0x7d1496 | 8b4624 | mov | eax, dword ptr [esi + 0x24] |
| 0x7d1499 | 85c0 | test | eax, eax |
| 0x7d149b | 7407 | je | 0x7d14a4 |
| 0x7d149d | 50 | push | eax |
| 0x7d149e | e8457fffff | call | 0x7c93e8 |
| 0x7d14a3 | 59 | pop | ecx |
| 0x7d14a4 | 8b4628 | mov | eax, dword ptr [esi + 0x28] |
| 0x7d14a7 | 85c0 | test | eax, eax |
| 0x7d14a9 | 7407 | je | 0x7d14b2 |
| 0x7d14ab | 50 | push | eax |
| 0x7d14ac | e8377fffff | call | 0x7c93e8 |
| 0x7d14b1 | 59 | pop | ecx |
| 0x7d14b2 | 8b4630 | mov | eax, dword ptr [esi + 0x30] |
| 0x7d14b5 | 85c0 | test | eax, eax |
| 0x7d14b7 | 7407 | je | 0x7d14c0 |
| 0x7d14b9 | 50 | push | eax |
| 0x7d14ba | e8297fffff | call | 0x7c93e8 |
| 0x7d14bf | 59 | pop | ecx |
| 0x7d14c0 | 8b4638 | mov | eax, dword ptr [esi + 0x38] |
| 0x7d14c3 | 85c0 | test | eax, eax |
| 0x7d14c5 | 7407 | je | 0x7d14ce |
| 0x7d14c7 | 50 | push | eax |
| 0x7d14c8 | e81b7fffff | call | 0x7c93e8 |
| 0x7d14cd | 59 | pop | ecx |
| 0x7d14ce | 8b4640 | mov | eax, dword ptr [esi + 0x40] |
| 0x7d14d1 | 85c0 | test | eax, eax |
| 0x7d14d3 | 7407 | je | 0x7d14dc |
| 0x7d14d5 | 50 | push | eax |
| 0x7d14d6 | e80d7fffff | call | 0x7c93e8 |
| 0x7d14db | 59 | pop | ecx |
| 0x7d14dc | 8b4644 | mov | eax, dword ptr [esi + 0x44] |
| 0x7d14df | 85c0 | test | eax, eax |
| 0x7d14e1 | 7407 | je | 0x7d14ea |
| 0x7d14e3 | 50 | push | eax |
| 0x7d14e4 | e8ff7effff | call | 0x7c93e8 |
| 0x7d14e9 | 59 | pop | ecx |
| 0x7d14ea | 8b4650 | mov | eax, dword ptr [esi + 0x50] |
| 0x7d14ed | 3d20cb8700 | cmp | eax, 0x87cb20 |
| 0x7d14f2 | 7407 | je | 0x7d14fb |
| 0x7d14f4 | 50 | push | eax |
| 0x7d14f5 | e8ee7effff | call | 0x7c93e8 |
| 0x7d14fa | 59 | pop | ecx |
| 0x7d14fb | 56 | push | esi |
| 0x7d14fc | e8e77effff | call | 0x7c93e8 |
| 0x7d1501 | 59 | pop | ecx |
| 0x7d1502 | 6a00 | push | 0 |
| 0x7d1504 | ff35a8c78700 | push | dword ptr [0x87c7a8] |
| 0x7d150a | ff15ac127e00 | call | dword ptr [0x7e12ac] |
| 0x7d1510 | 5e | pop | esi |
| 0x7d1511 | c3 | ret |  |

- body_rows=62; first_ret=0x7d1511; sentinel_rows=2; indirect_slots=2
- slot 0x7e12b8 loaded_at=0x7d148a whole_tsv_hits=3
- slot 0x7e12ac loaded_at=0x7d150a whole_tsv_hits=4

## PE byte anchors

| VA | file_offset | section | pe_bytes8 | tsv_raw | match |
| --- | --- | --- | --- | --- | --- |
| 0x7c9cce | 0x3c9cce | .text | e8387700006a0889 | e838770000 | YES |
| 0x7cb49d | 0x3cb49d | .text | e8695f00008b4c24 | e8695f0000 | YES |
| 0x7cb4aa | 0x3cb4aa | .text | e85c5f00008b4814 | e85c5f0000 | YES |
| 0x7cb915 | 0x3cb915 | .text | e8f15a00008b4d08 | e8f15a0000 | YES |
| 0x7d140c | 0x3d140c | .text | 57ff1500127e00ff | 57 | YES |
| 0x7d1472 | 0x3d1472 | .text | a1a8c7870083f8ff | a1a8c78700 | YES |
| 0x7d1473 | 0x3d1473 | .text | a8c7870083f8ff0f | none | NO |
| 0x7d148a | 0x3d148a | .text | ff15b8127e008bf0 | ff15b8127e00 | YES |
| 0x7d14ed | 0x3d14ed | .text | 3d20cb8700740750 | 3d20cb8700 | YES |
| 0x7d1504 | 0x3d1504 | .text | ff35a8c78700ff15 | ff35a8c78700 | YES |
| 0x7e12ac | 0x3e12ac | .rdata | 580d4100380d4100 | none | NO |
| 0x7e12b8 | 0x3e12b8 | .rdata | 8c0d41009a0d4100 | none | NO |

## Controls

- A positive (18 xrefs, four disputed present, PE anchors match): PASS
- A negative (fake 0x7d140c zero xrefs=0): PASS
- B positive (sentinel at 0x7d1472 and 0x7d1504, PE bytes match): PASS
- B negative (fake 0x7d1473 call=0 jmp=0): PASS

Note: indirect slot VAs 0x7e12ac and 0x7e12b8 lie in .rdata and hold pointer values;
their PE bytes are pointer-table data, not call opcodes. Code bytes are verified at
the call sites 0x7d150a (ff15ac127e00) and 0x7d148a (ff15b8127e00).

