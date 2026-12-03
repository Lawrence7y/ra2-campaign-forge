# R301 Card A Summary

## Verdict: H1 SUPPORTED

Inside dispatcher 0x7cfb13 (body 0x7cfb13..0x7cfe1b, 275 instructions), both candidate globals are live:
- 0xb78b8c: read at 0x7cfb63 (a18c8bb700, mov eax,[0xb78b8c]) and written at 0x7cfc08 (891d8bb700, mov [0xb78b8c],ebx).
- 0xb78b90: compared at 0x7cfdf5 (3b1d908bb700, cmp ebx,[0xb78b90]) and cleared at 0x7cfe08 (8325908bb70000, and [0xb78b90],0).

Both globals therefore take part in load/store/compare/clear operations in the dispatcher. H2 (0xb78b8c never read, merely independent scratch) is contradicted by 0x7cfb63 and 0x7cfc08. This supports H1: the pair behaves as cursor-like bounds for the walk, with 0xb78b90 as an upper guard and 0xb78b8c as a saved/advanced position. No runtime values or object identities are inferred.

## Callers (all PROVEN_BOUNDED)
- Call at 0x7c9484 (e88a660000); index esi defined at 0x7c946f (8b742408), compared at 0x7c9473 (3b3584c58700) against [0x87c584], pushed at 0x7c9483 (56).
- Call at 0x7d0fb6 (e858ebffff); index esi compared at 0x7d0f9a (3b3584c58700), pushed at 0x7d0fb5 (56).
- Call at 0x7d33ab (e863c7ffff); index ebx defined at 0x7d3383 (8bde), compared at 0x7d339b (3b1d84c58700), pushed at 0x7d33aa (53).

Other [0x87c584] references: 0x7cf762 (a184c58700) read and 0x7cf778 (a384c58700) write.

## Verification
- Cited instruction addresses: 437; PE byte matches: 437; mismatches: 0 (ImageBase 0x400000, minimal section walk).
- Controls: 4 total, 4 PASS, 0 FAIL (compare at 0x7c9473, descriptor reads at 0x7cfb13, fake target 0x7cfb14 zero calls, nearby 0xb78ba0 unreferenced).
- SHA256 evidence.py: 4d46eb24f6973ba78d0e09607df201ed5c5f31c5356ab47f671c7018ad2c500e
- SHA256 result.txt: 334d945f1c9a960ab20cfd44d319b6d9c6226d221165c94a5658214e6b97b317
- SHA256 insn.tsv: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- SHA256 gamemd.exe: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476

