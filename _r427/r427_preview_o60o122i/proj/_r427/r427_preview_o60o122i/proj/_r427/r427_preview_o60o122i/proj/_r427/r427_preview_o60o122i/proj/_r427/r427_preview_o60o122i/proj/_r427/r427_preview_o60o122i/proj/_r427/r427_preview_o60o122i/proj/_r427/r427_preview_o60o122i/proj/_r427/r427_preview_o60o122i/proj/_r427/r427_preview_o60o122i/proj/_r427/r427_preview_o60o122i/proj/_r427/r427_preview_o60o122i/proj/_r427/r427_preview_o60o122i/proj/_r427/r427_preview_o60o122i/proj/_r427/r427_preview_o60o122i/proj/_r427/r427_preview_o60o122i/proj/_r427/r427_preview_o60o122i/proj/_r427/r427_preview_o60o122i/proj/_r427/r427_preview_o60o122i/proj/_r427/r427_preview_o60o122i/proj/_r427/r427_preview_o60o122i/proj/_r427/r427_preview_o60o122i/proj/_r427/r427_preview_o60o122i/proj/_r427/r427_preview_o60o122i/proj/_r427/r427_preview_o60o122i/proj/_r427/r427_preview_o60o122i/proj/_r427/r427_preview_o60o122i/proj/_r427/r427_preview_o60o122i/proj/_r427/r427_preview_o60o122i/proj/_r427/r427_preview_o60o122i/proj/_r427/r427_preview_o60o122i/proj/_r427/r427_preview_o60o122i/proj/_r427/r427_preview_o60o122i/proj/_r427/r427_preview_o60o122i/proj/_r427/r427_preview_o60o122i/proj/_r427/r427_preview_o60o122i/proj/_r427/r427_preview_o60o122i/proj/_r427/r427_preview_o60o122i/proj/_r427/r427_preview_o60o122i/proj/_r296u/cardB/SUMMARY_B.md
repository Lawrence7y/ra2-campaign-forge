S296U CARD B SUMMARY
verdict: H1

DECISION
Static bytes do not establish a strict allocator/free pairing between 0x7c8b3d and 0x7c8e17. There is no decoded E8/E9 direct edge between their ret-bounded bodies, their exact decoded direct-caller sets are disjoint, their body call targets differ, and their argument shapes differ. A coarse function-proxy shows 659 overlapping owner labels, but no owner reaches 50 percent of both caller sets, so no shared dominant caller is established. Runtime free success, heap state, and object identity remain win-main dynamic claims and are not inferred here.

DECODED E8/E9 DIRECT-CALLER CENSUS
decoding_rule: target = (caller_addr + instruction_len + signed_disp32) & 0xffffffff
0x7c8b3d hits: 4498, distinct caller addresses: 4498
0x7c8e17 hits: 2832, distinct caller addresses: 2832
0x7c8b3e fake target hits: 0 (negative control passed)
0x7c9442 hits: 2 (0x7c8e1d from 0x7c8e17 body, 0x7c943a)
exact caller address overlap 0x7c8b3d vs 0x7c8e17: 0
function-proxy owner overlap: 659 (approximate; internal branch targets included)
dominant shared proxy owner at >=50 percent of both sets: none

RET-BOUNDED BODIES
0x7c8b3d: 4 rows, push dword ptr [esp+4]; call 0x7c93e8 at 0x7c8b41; pop ecx; ret. Direct call target 0x7c93e8; push 1, pop 1, ret 1; one stack operand reference.
0x7c8e17: 6 rows, push 1; push dword ptr [esp+8]; call 0x7c9442 at 0x7c8e1d; pop ecx; pop ecx; ret. Direct call target 0x7c9442; push 2, pop 2, ret 1; one stack operand reference.
Argument shapes distinct by push/pop count: True.
Decoded anchor-edge census from bodies: 1 edge total, 0x7c8e1d -> 0x7c9442 (positive control only). No A->B, no A->0x7c9442, no B->A.

PE ANCHORS
ImageBase 0x400000; all anchors in .text (rva 0x1000, vsize 0x3df38d, raw_ptr 0x1000, raw_size 0x3e0000).
0x7c8b3d rva 0x3c8b3d file_off 3967805 bytes16 ff742404e8a208000059c3558bec81ec
0x7c8b3e rva 0x3c8b3e file_off 3967806 bytes16 742404e8a208000059c3558bec81ecf8
0x7c8e17 rva 0x3c8e17 file_off 3968535 bytes16 6a01ff742408e8200600005959c3558b
0x7c8e18 rva 0x3c8e18 file_off 3968536 bytes16 01ff742408e8200600005959c3558bec
0x7c9442 rva 0x3c9442 file_off 3970114 bytes16 837c2404e07722ff742404e81c000000
0x7c9443 rva 0x3c9443 file_off 3970115 bytes16 7c2404e07722ff742404e81c00000085
PE bytes at 0x7c8b3d match TSV instruction bytes ff742404 e8a2080000 59 c3.
PE bytes at 0x7c8e17 match TSV instruction bytes 6a01 ff742408 e820060000 59 59 c3.

CONTROLS
positive: 0x7c8e1d decoded call to 0x7c9442 present = True
positive: 0x7c8b3d body starts push and ends ret = True
negative: fake target 0x7c8b3e decoded call hits = 0 = True
negative: address+1 PE bytes differ for all four probed addresses = True

HASHES
TSV sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
result body sha256: 47b3701fb6abbf212e50db59ce649e25e7f6806f1ced5b0bbf20aa9e73b9855f
result.txt sha256: 9db6038e383bfa3568c67b1055a2230fc0f4487bafe80ace348115aa6e729c59
evidence.py sha256: 267ea358ccc8e5c4b5d1e631159568374c29ed5f03e7cb7f7b056f8c59bb62a5
TSV rows: 1392706, matches expected.

TURNS
requested: 80
actual assistant turns elapsed: 13
final files: evidence.py, result.txt, SUMMARY_B.md
encoding: LF only, zero CR, zero backticks in all three files
