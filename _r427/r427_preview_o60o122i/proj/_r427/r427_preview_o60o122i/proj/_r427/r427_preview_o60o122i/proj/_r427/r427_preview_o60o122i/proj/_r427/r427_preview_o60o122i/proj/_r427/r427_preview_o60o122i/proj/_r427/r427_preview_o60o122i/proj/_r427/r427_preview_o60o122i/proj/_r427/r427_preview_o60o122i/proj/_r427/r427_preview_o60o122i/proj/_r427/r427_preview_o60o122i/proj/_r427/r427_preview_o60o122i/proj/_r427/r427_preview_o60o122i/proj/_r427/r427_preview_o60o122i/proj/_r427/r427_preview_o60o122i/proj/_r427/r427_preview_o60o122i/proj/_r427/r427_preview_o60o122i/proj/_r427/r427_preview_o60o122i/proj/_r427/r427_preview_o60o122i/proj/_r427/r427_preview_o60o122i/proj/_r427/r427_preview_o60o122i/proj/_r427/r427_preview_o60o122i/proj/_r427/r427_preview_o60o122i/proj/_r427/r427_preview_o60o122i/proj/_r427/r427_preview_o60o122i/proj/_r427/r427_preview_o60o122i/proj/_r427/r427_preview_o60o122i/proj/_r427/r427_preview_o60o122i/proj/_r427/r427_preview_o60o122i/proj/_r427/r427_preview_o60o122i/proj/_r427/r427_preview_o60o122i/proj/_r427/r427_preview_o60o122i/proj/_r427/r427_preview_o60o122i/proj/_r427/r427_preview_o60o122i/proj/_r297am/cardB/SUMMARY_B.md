# R297AM Card B Summary

Verdict: H2. The three raw-dword-discovered vtable slot zero writer families are several disjoint families, not one shared construction pattern.

Reason: the seven store rows split into five distinct destination forms (absolute 0x884d00, ebx+0x5518, ebp+0x5518, esi+0x5518, edi+0x0) and seven distinct ret-bounded body starts. In particular, 0x6cfe6e stores 0x7edfac to [edi] with displacement 0, while the 0x5518 displacement pattern appears at 0x40d29b, 0x5bda68, 0x5be0b4, 0x5be9cd and 0x6922cb, and 0x40d1bc uses an absolute address. There are zero exact decoded E8/E9 in-edges and zero exact caller sites for any store site or body start, so the families do not share a decoded caller structure either.

## Exact counts

- TSV rows: 1392706
- Target token rows: 0x7e195c = 4, 0x7edfac = 2, 0x7f108c = 1
- Store rows: 7; all target rows are stores
- Distinct destination forms: 5
- Distinct ret-bounded body starts: 7
- Decoded E8/E9 branch rows in corpus: 71538
- Decoded E8/E9 in-edges to any of the 14 store or body-start sites: 0
- Operand-token endpoint hits to those sites: 0
- Exact caller sites: 0; caller-body token counts are therefore corpus-wide counts: 0xb0cc1c = 6, 0xb0cb78 = 21, 0xb0c1c0 = 26, 0x7e195c = 4, 0x7edfac = 2, 0x7f108c = 1

## Byte anchors

- 40d1bc c705004d88005c197e00: absolute [0x884d00], imm 0x7e195c, body 0x40d1a6-0x40d1fe, 32 rows, 89 bytes
- 40d29b c783185500005c197e00: ebx+0x5518, imm 0x7e195c, body 0x40d287-0x40d2ee, 40 rows, 106 bytes
- 5bda68 c786185500005c197e00: esi+0x5518, imm 0x7e195c, body 0x5bda35-0x5bda75, 24 rows, 65 bytes
- 5be0b4 c785185500005c197e00: ebp+0x5518, imm 0x7e195c, body 0x5bdf68-0x5be6bf, 625 rows, 1882 bytes
- 5be9cd c78618550000acdf7e00: esi+0x5518, imm 0x7edfac, body 0x5be9a7-0x5be9da, 20 rows, 54 bytes
- 6922cb c786185500008c107f00: esi+0x5518, imm 0x7f108c, body 0x692285-0x6922d8, 27 rows, 84 bytes
- 6cfe6e c707acdf7e00: edi+0x0, imm 0x7edfac, body 0x6cfe1a-0x6d024d, 395 rows, 1076 bytes

## PE raw dword hits

- .text: 0x7e195c at VAs 0x40d1c2, 0x40d2a1, 0x5bda6e, 0x5be0ba; 0x7edfac at 0x5be9d3, 0x6cfe70; 0x7f108c at 0x6922d1
- .rdata: 0x6d1770 appears 3 times with values 0x7e195c, 0x7edfac, 0x7f108c; 0x6d0a20 appears 3 times with values 0x7e19a4, 0x7edff4, 0x7f10d4
- Slot plus 0x48 addresses 0x7e19a4, 0x7edff4, 0x7f10d4: 0 raw dword hits each
- Total counts: 0x7e195c = 4, 0x7edfac = 2, 0x7f108c = 1, 0x6d1770 = 3, 0x6d0a20 = 3, plus-0x48 addresses = 0 each

## Controls and hashes

- Fake tokens 0x7e195d, 0x7edfad, 0x7f108d: 0 TSV rows each
- TSV sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- result.txt rows: 399; CR count 0; backtick count 0
- evidence.py CR count 0; backtick count 0

## Turn accounting

Requested budget: 80 turns. Actual: 16 assistant turns including this summary and final verification. Variance: 64 turns unused.
