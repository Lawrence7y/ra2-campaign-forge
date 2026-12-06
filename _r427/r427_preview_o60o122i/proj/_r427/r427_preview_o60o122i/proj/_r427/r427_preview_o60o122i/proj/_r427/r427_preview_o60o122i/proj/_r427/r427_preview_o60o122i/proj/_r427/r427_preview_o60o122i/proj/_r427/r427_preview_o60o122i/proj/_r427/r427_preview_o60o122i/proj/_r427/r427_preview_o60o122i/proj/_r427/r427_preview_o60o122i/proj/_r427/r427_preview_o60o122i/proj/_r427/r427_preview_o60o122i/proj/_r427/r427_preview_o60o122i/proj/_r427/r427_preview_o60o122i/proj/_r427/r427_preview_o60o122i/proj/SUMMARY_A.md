# SUMMARY A: R300 Card A static loops

Task id: R300-CARD-A-LOOPS

## Ruling

H1: one shared object array. The runtime init loop at 0x7cb390..0x7cb3ab and the second loop based at 0x87bf60 operate on the same 0x20-byte-stride object array beginning at 0x87bf50. The second loop is a second phase of the same initialization pass entered by direct fallthrough at 0x7cb3ab -> 0x7cb3ad, not a distinct structure pass.

## Discriminating observation

Both loops step the same 0x20 grid:

- Loop A enumerates object addresses 0x87bf50 + k*0x20 for k=0..19 (bound 0x87c1d0 exclusive) and stores each address as a pointer into an external runtime table at [edx+ecx] with edx = [0xb78bc4]. It does not write into the objects themselves.
- Loop B starts at 0x87bf60 = 0x87bf50 + 0x10, the +0x10 field of object 0, and writes to 0x87bf60, 0x87bf80, 0x87bfa0 with the same 0x20 stride (bound 0x87bfc0 exclusive). These are the +0x10 dwords of objects 0, 1, 2.

Static byte anchors on disk confirm the +0x10 slots belong to the same objects:

- 0x87bf50: e0 8b b7 00 (vptr 0x00b78be0), plus 01 01 00 00 at +0x0c.
- 0x87bf70: dword +0x0c = 02 00 00 00 and dword +0x10 = 01 00 00 00.
- 0x87bf90: dword +0x0c = 02 00 00 00 and dword +0x10 = 02 00 00 00.
- 0x87c1d0: 20 05 93 19 = 0x19930520, CRT sentinel after the last object at 0x87c1b0..0x87c1cf. In loop A it is only the strict jl upper bound and is never stored; the TSV uses at 7cc1ab and 7cc1b4 are an independent anchor, not a 21st slot.

## Evidence summary

PE: imagebase 0x00400000, 5 sections; all queried VAs lie in .data (va 0x00812000, rawptr 0x412000). exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.

VA mapping (raw = 0x412000 + (VA - 0x812000)):

- 0x87bf50 -> raw 0x47bf50, e0 8b b7 00 00 00 00 00 e0 8b b7 00 01 01 00 00
- 0x87bf60 -> raw 0x47bf60, 00 00 00 00 00 00 00 00 00 10 00 00 00 00 00 00
- 0x87c1b0 -> raw 0x47c1b0, 16 zero bytes
- 0x87c1d0 -> raw 0x47c1d0, 20 05 93 19 00 00 00 00 00 00 00 00 00 00 00 00

Loop A (0x7cb390..0x7cb3ab): xor ecx,ecx; mov eax,0x87bf50; mov edx,[0xb78bc4]; mov [ecx+edx],eax; add eax,0x20; add ecx,4; cmp eax,0x87c1d0; jl 0x7cb397. Back edge to 0x7cb397, fallthrough to loop B at 0x7cb3ad. Base 0x87bf50, stride 0x20, bound 0x87c1d0 exclusive, 20 slots. Destination external pointer table. No vptr or object slot write.

Loop B (0x7cb3ad..0x7cb3e1): xor ecx,ecx; mov edx,0x87bf60; at 0x7cb3b4 esi=ecx>>5, eax=ecx and 0x1f, esi=[esi*4+0xb78a80], eax=[esi+eax*36]; if eax == -1 or eax == 0 then or dword [edx], 0xffffffff; add edx,0x20; inc ecx; cmp edx,0x87bfc0; jl 0x7cb3b4. Back edge to 0x7cb3b4, exit pop esi / ret. Base 0x87bf60, stride 0x20, bound 0x87bfc0 exclusive, 3 slots. Destination the +0x10 field of objects 0..2. No vptr write.

Dispatcher at 0x7cb3fd and 0x7cb44f: range check 0x87bf50..0x87c1b0 with the bound INCLUSIVE (cmp eax,0x87c1b0 / ja 0x7cb41d rejects only va > 0x87c1b0), index = ((va - 0x87bf50) >> 5) + 0x1c = 28..47, field +0x1c, confirming one 0x20-stride array of 20 objects. Loop B source detail: ecx = 0,1,2 so esi = ecx >> 5 is always 0 (source row always [0xb78a80]) and eax = 9*ecx gives row offsets 0x00, 0x24, 0x48.

TSV: _r281_lead/insn.tsv, 1392706 lines, sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e. Direct cross references: 0x87bf50 at 7cb392, 7cb3fd, 7cb44f; 0x87bf60 at 7cb3af; 0x87c1b0 at 7cb406, 7cb458; 0x87c1d0 at 7cb3a6, 7cc1ab, 7cc1b4. All TSV lines match capstone decode from raw bytes.

Controls: positive control is the stride-0x20 loop pair itself (add eax,0x20 at 7cb3a0, add edx,0x20 at 7cb3d7, sar eax,5 at 7cb40f), all PASS. Negative control 0x87bf30 (0x20 before first base) is ASCII object data, not addressed by either loop; negative control 0x87c1f0 (0x20 after final bound) is a pointer run 0x007f9780/7c/78/74 with zero TSV references; both PASS.

No gamemd.exe launch, no runtime value inference. Full evidence in _r300/cardA/result.txt.

Task id: R300-CARD-A-LOOPS
Actual turns: 34 (includes cross-family audit reconciliation).
