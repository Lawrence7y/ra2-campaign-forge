# R322 Card B Summary - 12-byte record table

## Verdict
H1 CONFIRMED. The globals form a fixed 10-element table of 12-byte records with first-dword key lookup in two lookup helpers.

## Anchors
- PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, image base 0x400000.
- TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 physical rows.
- symbols sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688, 988 classes.

## Evidence
- On-disk dwords: 0x87cb98=3, 0x87cb9c=7, 0x87cba0=120 (0x78), 0x87cba4=10 (0xa).
- Strict symbols vtable/COL/type-descriptor VA match against any of those four dwords: 0.
- Exact-token census: 11 hits total, all classified READ; zero writes to any of the three globals. Fake controls 0x87cb99, 0x87cb9d, 0x87cba5: 0 hits each.
- Helper 0x7d4b92: 25 instructions, 61 bytes through first ret. Contains lea edi,[ecx+ecx*2], lea edi,[edx+edi*4], add eax,0xc, bounds cmp eax,edi, key cmp dword ptr [edx+4],esi and loop cmp dword ptr [eax+4],esi. On miss returns eax=0 via xor eax,eax; on hit returns record pointer in eax.
- Helper 0x7d5a2e: 25 instructions, 58 bytes through first ret. Same 12-byte stride and +0xc, but key cmp dword ptr [edx],esi and loop cmp dword ptr [eax],esi. Same return convention.
- Direct E8/E9 xrefs: 0x7d48bd and 0x7d4a7b call 0x7d4b92 (two callers); 0x7d5903 calls 0x7d5a2e (one caller). No indirect pointer slots found in PE for either helper.
- Routine containing 0x7d48de: from preceding ret boundary 0x7d482c through 0x7d48de inclusive, 54 rows. Before 0x7d48de it calls 0x7d4b92, reads edi=[eax+8] and compares [eax+4], then writes [eax+8]=ecx at 0x7d48db. At 0x7d48de it reads count into ecx. The 12-byte stride computation (lea ecx,[ecx+ecx*2] etc.) occurs just after the inclusive window at 0x7d48ea, so the strict window flag MUL3=0 is expected and does not contradict H1.

## Controls
- POS-B1 CONFIRMED: both helper bodies implement count*3 then base+count*4 with pointer+0xc.
- POS-B2 CONFIRMED: one helper compares [edx+4], the other [edx].
- NEG-B1 CONFIRMED: zero decoded writes to all three globals; write count 0.
- NEG-B2 CONFIRMED: fake neighboring addresses zero exact-token hits.

## Turn accounting
Requested 80 turns. Actual 5 turns (2 recon, 1 targeted evidence, 2 fix/write). Delivered well under budget.

## Files
- evidence.py: one streaming TSV pass plus bounded PE and symbols reads.
- result.txt: complete measured output.
- SUMMARY_B.md: this file.
