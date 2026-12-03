# R296 Card A Summary

Verdict: H1. The three immediate compare-branch chains do not share one canonical guard source.

Distinguishing observation: site 0x7d339b compares ebx with [0x87c584], while 0x7c9473 and 0x7d0f9a compare esi with the same global. The first conditional jumps after the compares are three different branches: ja 0x7c949d, ja 0x7d0fe4 and ja 0x7d33c0. The immediate upstream setups also differ: a mov esi,[esp+8] under call 0x7c946e; a call 0x7cf7bd followed by test eax,eax and je 0x7d102e with esi not assigned in the window; and a mov ebx,esi after imul esi,[esp+0x14] plus align/clamp arithmetic. H2 is not supported.

Static method: one streaming pass over insn.tsv; rolling 16-row decoded buffer; 8-row forward capture; bounded 16-byte PE seeks; no full .text Capstone detail pass; no gamemd.exe launch and no runtime identity inference.

## Three condition-source rows

Site 0x007c9473:
compare: cmp esi, dword ptr [0x87c584]
left token: esi, register-derived
right token: dword ptr [0x87c584], memory-derived
first conditional jump: 7c947a 7721 ja 0x7c949d
immediate upstream: 7c944d call 0x7c946e; 7c946e push esi; 7c946f mov esi, dword ptr [esp + 8]
direct call targets in window: 0x7c946e, 0x7d06e8, 0x7cd9f5, 0x7cfb13

Site 0x007d0f9a:
compare: cmp esi, dword ptr [0x87c584]
left token: esi, register-derived
right token: dword ptr [0x87c584], memory-derived
first conditional jump: 7d0fa0 7742 ja 0x7d0fe4
immediate upstream: 7d0f77 cmp esi, -0x20; 7d0f7a ja 0x7d1059; 7d0f88 call 0x7cf7bd; 7d0f8e mov dword ptr [ebp + 0xc], eax; 7d0f91 test eax, eax; 7d0f94 je 0x7d102e. esi is not assigned in this 16-row window.
direct call targets in window: 0x7c93e8, 0x7cd9f5, 0x7cf7bd, 0x7cffc8

Site 0x007d339b:
compare: cmp ebx, dword ptr [0x87c584]
left token: ebx, register-derived
right token: dword ptr [0x87c584], memory-derived
first conditional jump: 7d33a1 771d ja 0x7d33c0
immediate upstream: 7d337b imul esi, dword ptr [esp + 0x14]; 7d3380 cmp esi, -0x20; 7d3383 mov ebx, esi; 7d3385 ja 0x7d3394; 7d3391 and esi, 0xfffffff0; 7d3396 cmp esi, -0x20; 7d3399 ja 0x7d33d5
direct call targets in window: 0x7cd9f5, 0x7cfb13, 0x7cda56

## PE anchors

0x007c9473: 3b3584c587005777216a09e872450000
0x007d0f9a: 3b3584c587007742565350e81ef0ffff
0x007d339b: 3b1d84c58700771d6a09e84ba6ffff53
negative 0x007c9474: 3584c587005777216a09e87245000056
negative 0x007d0f9b: 3584c587007742565350e81ef0ffff83

The observed compare encoding is 3B /r, not the 81 BE or 81 FB style named in the card. The disp32 84 c5 87 00 is present at all three sites, and each PE 16-byte prefix exactly matches its TSV row encoding.

## Controls and hashes

TSV sha256 expected: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
TSV sha256 actual: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
TSV rows expected: 1392706
TSV rows actual: 1392706
PE sha256 expected: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
PE sha256 actual: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
Positive control 0x007c9473: EXACT_ENCODING_AT_START=True
Positive control 0x007d0f9a: EXACT_ENCODING_AT_START=True
Positive control 0x007d339b: EXACT_ENCODING_AT_START=True
Negative control 0x007c9474: EXACT_ENCODING_AT_START=False, ENCODING_FOUND_AT_ANY_OFFSET=False
Negative control 0x007d0f9b: EXACT_ENCODING_AT_START=False, ENCODING_FOUND_AT_ANY_OFFSET=False
result.txt sha256: 9a424432e92300d29331844dec0acd72c9dcf9f845ab3f6f8ce821fb2d728cc6
evidence.py sha256: 3fd5ddd0c53cd2b2df6ee0963effcfd5b36c355b9cf46f6d971c1b58269a80ab

## Missing evidence boundary

The windows do not prove full dataflow provenance to function arguments. Exact missing evidence:
- 0x007c9473: the caller supplying dword ptr [esp + 4] before call 0x7c946e is outside the 16-row backward window.
- 0x007d0f9a: the assignment of esi before 0x7d0f68 is outside the window; only the later cmp esi,-0x20 path is visible.
- 0x007d339b: the origins of dword ptr [esp + 0xc] and dword ptr [esp + 0x14] used by imul are outside the window.
These gaps do not affect the H1/H2 distinction, which is already decided by the compared registers, the differing immediate upstream operations and the three distinct branch targets.

## Turn accounting

Requested turn budget: 80
Actual tool invocations: 8 including final verification (4 Bash, 3 Write, 1 final verification Bash)
Dynamic tasks launched: 0
gamemd.exe launched: no
