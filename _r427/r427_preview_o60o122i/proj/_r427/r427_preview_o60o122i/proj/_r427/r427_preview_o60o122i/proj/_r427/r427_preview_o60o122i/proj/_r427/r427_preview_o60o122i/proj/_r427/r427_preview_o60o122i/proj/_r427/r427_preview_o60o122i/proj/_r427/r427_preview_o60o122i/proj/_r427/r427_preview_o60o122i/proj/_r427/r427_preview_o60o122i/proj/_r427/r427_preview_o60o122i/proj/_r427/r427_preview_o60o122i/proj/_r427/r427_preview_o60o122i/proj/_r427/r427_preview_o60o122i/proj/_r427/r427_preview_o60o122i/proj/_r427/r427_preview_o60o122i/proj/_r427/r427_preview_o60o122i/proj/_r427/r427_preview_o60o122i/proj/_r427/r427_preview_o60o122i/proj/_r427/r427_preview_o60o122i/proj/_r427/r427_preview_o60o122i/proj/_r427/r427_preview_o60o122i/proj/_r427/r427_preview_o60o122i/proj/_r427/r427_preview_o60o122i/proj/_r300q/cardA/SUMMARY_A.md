# SUMMARY A: 0xb78bc4 AND 0xb78a80 STATIC VERDICT

VERDICT: H1

Justification: 0xb78bc4 is a mutable table pointer whose dword cells receive the 20 object addresses
0x87bf50..0x87c1b0 in Loop A, and the pointer itself is overwritten twice with allocator call returns;
0xb78a80 is a separate global (0x144 bytes lower) used as an indexed row dword table with q=ecx>>5 and a
36-byte column stride. Both globals are .data BSS with no PE raw bytes, so no static vtable literal is stored
into either global. H2 is impossible because the static addresses differ; H3 is unnecessary because decoded
rows and PE mapping discriminate the roles.

## Key numbers

| item | value |
| --- | --- |
| TSV sha256 recomputed | 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e |
| TSV sha256 expected / match | 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e / PASS |
| TSV lines recomputed / expected | 1392706 / 1392706 |
| PE sha256 recomputed / match | 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 / PASS |
| PE file length | 4825360 |
| 0xb78bc4 decoded refs | 19 |
| 0xb78bc4 load/store/lea/immediate | 17/2/0/0 |
| 0xb78a80 decoded refs | 38 |
| 0xb78a80 load/store/lea/immediate | 27/1/8/2 |
| Loop A object count | 20 |
| Loop B iterations | 3 (ecx 0,1,2) |
| Loop B row index for ecx 0,1,2 | 0,0,0 (all dword at 0xb78a80) |
| BSS globals with no PE bytes | 0xb78bc4, 0xb78a80, 0xb78bc0 |
| Positive control bytes at 0x87c2a8 | 00 00 00 00 38 82 b7 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 |
| ret body containing both stores | 0x7cb33d..0x7cb3e4 |
| vtable literal written into 0xb78bc4 | NO |
| result.txt sha256 (content before final hash line) | f61582ebde8e1e05edaa63ae23f19500f361f46e70e30646230577e91e677225 |

## 0xb78bc4 reference table

| addr | kind | decoded row |
| --- | --- | --- |
| 7cb277 | load | 7cb277 mov eax, dword ptr [0xb78bc4] |
| 7cb290 | load | 7cb290 mov eax, dword ptr [0xb78bc4] |
| 7cb2d2 | load | 7cb2d2 mov eax, dword ptr [0xb78bc4] |
| 7cb365 | store | 7cb365 mov dword ptr [0xb78bc4], eax |
| 7cb37e | store | 7cb37e mov dword ptr [0xb78bc4], eax |
| 7cb397 | load | 7cb397 mov edx, dword ptr [0xb78bc4] |
| 7d2dc3 | load | 7d2dc3 mov eax, dword ptr [0xb78bc4] |
| 7d2dde | load | 7d2dde mov ecx, dword ptr [0xb78bc4] |
| 7d2e11 | load | 7d2e11 mov ecx, dword ptr [0xb78bc4] |
| 7d2e1a | load | 7d2e1a mov eax, dword ptr [0xb78bc4] |
| 7d2e30 | load | 7d2e30 mov eax, dword ptr [0xb78bc4] |
| 7d2e42 | load | 7d2e42 mov eax, dword ptr [0xb78bc4] |
| 7d3419 | load | 7d3419 mov eax, dword ptr [0xb78bc4] |
| 7d3442 | load | 7d3442 mov eax, dword ptr [0xb78bc4] |
| 7d3454 | load | 7d3454 mov eax, dword ptr [0xb78bc4] |
| 7d3461 | load | 7d3461 mov eax, dword ptr [0xb78bc4] |
| 7d57a7 | load | 7d57a7 mov eax, dword ptr [0xb78bc4] |
| 7d57ba | load | 7d57ba mov eax, dword ptr [0xb78bc4] |
| 7d57d8 | load | 7d57d8 mov eax, dword ptr [0xb78bc4] |

## 0xb78a80 reference table

| addr | kind | decoded row |
| --- | --- | --- |
| 7cb3be | load | 7cb3be mov esi, dword ptr [esi*4 + 0xb78a80] |
| 7ce23e | load | 7ce23e mov ecx, dword ptr [ecx*4 + 0xb78a80] |
| 7d0778 | load | 7d0778 mov edi, dword ptr [edi*4 + 0xb78a80] |
| 7d07f6 | load | 7d07f6 mov ecx, dword ptr [ecx*4 + 0xb78a80] |
| 7d086e | load | 7d086e mov eax, dword ptr [ecx*4 + 0xb78a80] |
| 7d0875 | lea | 7d0875 lea edi, [ecx*4 + 0xb78a80] |
| 7d0d6c | load | 7d0d6c mov ecx, dword ptr [ecx*4 + 0xb78a80] |
| 7d0de0 | lea | 7d0de0 lea ebx, [eax*4 + 0xb78a80] |
| 7d2a8b | load | 7d2a8b mov ecx, dword ptr [ecx*4 + 0xb78a80] |
| 7d2b30 | load | 7d2b30 mov eax, dword ptr [eax*4 + 0xb78a80] |
| 7d2fe9 | load | 7d2fe9 mov ecx, dword ptr [ecx*4 + 0xb78a80] |
| 7d30e5 | lea | 7d30e5 lea edi, [eax*4 + 0xb78a80] |
| 7d3186 | store | 7d3186 mov dword ptr [0xb78a80], esi |
| 7d31af | load | 7d31af mov eax, dword ptr [0xb78a80] |
| 7d3281 | load | 7d3281 mov ecx, dword ptr [ecx*4 + 0xb78a80] |
| 7d32a6 | load | 7d32a6 mov ecx, dword ptr [0xb78a80] |
| 7d3323 | immediate | 7d3323 mov esi, 0xb78a80 |
| 7d5656 | lea | 7d5656 lea edi, [eax*4 + 0xb78a80] |
| 7d764f | load | 7d764f mov ecx, dword ptr [ecx*4 + 0xb78a80] |
| 7d76f8 | load | 7d76f8 mov ecx, dword ptr [ecx*4 + 0xb78a80] |
| 7d776e | load | 7d776e mov ecx, dword ptr [ecx*4 + 0xb78a80] |
| 7d93bc | immediate | 7d93bc mov ebp, 0xb78a80 |
| 7d947c | lea | 7d947c lea ecx, [ebx*4 + 0xb78a80] |
| 7d94d7 | lea | 7d94d7 lea edi, [eax*4 + 0xb78a80] |
| 7d9553 | lea | 7d9553 lea edi, [eax*4 + 0xb78a80] |
| 7d95d6 | load | 7d95d6 mov ecx, dword ptr [ecx*4 + 0xb78a80] |
| 7d968b | load | 7d968b mov ecx, dword ptr [ecx*4 + 0xb78a80] |
| 7d96b7 | load | 7d96b7 mov esi, dword ptr [ecx*4 + 0xb78a80] |
| 7d96be | lea | 7d96be lea ebx, [ecx*4 + 0xb78a80] |
| 7d9716 | load | 7d9716 mov ecx, dword ptr [ecx*4 + 0xb78a80] |
| 7da082 | load | 7da082 mov edx, dword ptr [edx*4 + 0xb78a80] |
| 7da535 | load | 7da535 mov ecx, dword ptr [ecx*4 + 0xb78a80] |
| 7da681 | load | 7da681 mov edx, dword ptr [edx*4 + 0xb78a80] |
| 7dac2a | load | 7dac2a mov ecx, dword ptr [ecx*4 + 0xb78a80] |
| 7dc30b | load | 7dc30b mov edi, dword ptr [edi*4 + 0xb78a80] |
| 7dc426 | load | 7dc426 mov ecx, dword ptr [ecx*4 + 0xb78a80] |
| 7dc47d | load | 7dc47d mov ecx, dword ptr [ecx*4 + 0xb78a80] |
| 7ddf8f | load | 7ddf8f mov ecx, dword ptr [ecx*4 + 0xb78a80] |

All 19 supplied 0xb78bc4 references verified: PASS
Loop A expected rows present: PASS
Loop B expected rows present: PASS
