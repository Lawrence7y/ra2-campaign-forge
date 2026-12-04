# R307B Card A Summary

Role: executor, family hy4. Static-only: decoded TSV, bounded PE byte reads, symbols.json. No gamemd.exe launch, no whole-text detail disassembly.

## Verdict: H2

The 17 consumer-side read sites do not share a single dominant field-access profile under the card decision rule. The largest identical profile covers 6 of 17 sites, which is not a strict majority. Offset 0x0c recurs widely (12 of 17 sites), but call use and zero comparison differ across site groups, and one site has no detected field offset because it is a table-base load in the allocator/initializer body.

## Profiles

All 17 sites use table-index arithmetic; 16 have explicit or derived scale 4, and site 0x7cb397 uses scale 1 while writing the pointer table with an ecx stride of 4.

- n=6, scale 4, offsets 0x0c, no call use, no zero compare: 0x7d2dc3, 0x7d2dde, 0x7d2e11, 0x7d2e1a, 0x7d2e30, 0x7d2e42. These test byte ptr [object+0x0c] and write fields at +0x10, +4, +0x0c, +8, +0, +0x1c in the 0x7d2e42 subgroup.
- n=4, scale 4, no object field offset detected, call use, no zero compare: 0x7d3419, 0x7d3442, 0x7d3454, 0x7d3461. These include an explicit cmp edi,0x14 bound, test byte ptr [object+0x0c] in the loop body, add eax,0x20, and push object pointer to a call.
- n=3, scale 4, offsets 0x0c, call use, no zero compare: 0x7cb277, 0x7cb290, 0x7cb2d2. These test object+0x0c, read dword ptr [object+0x0c], and pass object pointers to calls at 0x7cb428, 0x7cb1cb, and 0x7cb47a.
- n=3, scale 4, offsets 0x0c and 0x1c, call use, zero compare: 0x7d57a7, 0x7d57ba, 0x7d57d8. These test byte ptr [object+0x0c], compare dword ptr [object+0x1c] with 0, and pass object pointers to calls.
- n=1, scale 1, no object field offset detected, no call use, no zero compare: 0x7cb397. This is the __ioinit loop that loads the table base and writes 20 dword pointers with [ecx+edx] and ecx stride 4.

Offset frequency: 0x0c at 12 sites, 0x1c at 3 sites. The repeated 0x0c and 0x1c accesses and the 0x20-object stride support a common 0x20-byte object layout across the real consumer bodies, but the strict profile histogram does not support one identical field-access profile across all 17 reads.

## Controls

- TSV sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, matches card.
- PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, matches card.
- Symbols sha256: 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688, matches card.
- TSV rows: 1392706, matches card.
- Token census: 19 rows, matching the known list exactly, missing NONE, extra NONE.
- Roles: 17 loads, 2 stores; store writers at 0x7cb365 and 0x7cb37e confirmed.
- Fake global b78bc5: 0 operand rows in the same streaming pass.
- PE byte anchors: all 17 load sites produced 24 bytes at file offset VA minus 0x400000; a1, 8b0d, and 8b15 prefixes match the TSV bytes at every site.
- Symbol check: 0 vtable_va or vfunc addresses equal to 0x87bf50 + 0x20*k for k 0..19.
- result.txt CR count 0, backtick count 0.
- result.txt sha256: 89bc05c6dac7658da13dabb21947e2c02576e1a9de43532298d019e7a5405f65.
- evidence.py sha256: f9c2fb1de14398f95aa7d5a28158596995296c67ec1b122a499cc36a24a059c0.

## Turn accounting

Requested budget: 80 turns. Actual turns used by this executor before deliverable: 16. Final evidence is from one reproducible run of evidence.py after the last collector correction.
