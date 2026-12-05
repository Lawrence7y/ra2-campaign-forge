# S356 R356 Card B Summary

VERDICT H2

Requested turns: 80. Actual assistant turns used for this card: 26. No overtime.

## Question and result

Do the 12 exact indirect-jump-table corpus targets resolve to one common game-code construct, or to multiple distinct constructs? Static evidence shows one enclosing ret-bounded function region but two distinct construct signatures. H1 is false because the signatures are not all the same. H3 is false because all hashes, row counts, byte-agreement checks and fake controls pass. H2 is the verdict.

No runtime claim is made. No claim is made that any branch is taken.

## Hashes and inputs

TSV: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv
TSV sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
TSV expected hash match: PASS
TSV physical lines: 1392706
TSV expected lines: 1392706
TSV line count match: PASS
TSV parse failures: 0

PE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
PE expected hash match: PASS
Image base: 0x400000, expected match PASS
Size of image: 0x796000
Sections: .text 0x401000 exec; .rdata 0x7e1000 noexec; .data 0x812000 noexec; .rsrc 0xb7a000 noexec; .detour 0xb93000 noexec.
IAT addresses resolved from bounded import parse: 306.

## Target selection

Four table bases hold 20 slots: 0x7ca0f0 has 4, 0x7ca16c has 8, 0x7ca1d8 has 4 and 0x7ca1e8 has 4. Sixteen PE-derived values are inside an executable section virtual span. Twelve of those have an exact corpus row and form the analysis set. The four in-section no-row values and the four non-address 0x7ca1e8 slots are emitted in the slot and fake-control tables. The 0x7ca1e8 jmp dword ptr row is emitted as second-control evidence; its bytes are code bytes of the exact corpus row at 0x7ca1ea and have no exact row at 0x7ca1e8.

## Target table

Columns: target, base, slot index, slot address, PE four bytes little-endian, in executable section, exact corpus row, first row mnemonic and operands.

0x7ca12c 0x7ca0f0 2 0x7ca0f8 2ca17c00 YES YES and edx, ecx
0x7ca150 0x7ca0f0 3 0x7ca0fc 50a17c00 YES YES and edx, ecx
0x7ca1cf 0x7ca16c 0 0x7ca16c cfa17c00 YES YES jmp dword ptr [edx*4 + 0x7ca1d8]
0x7ca1bc 0x7ca16c 1 0x7ca170 bca17c00 YES YES mov eax, dword ptr [esi + ecx*4 - 4]
0x7ca1b4 0x7ca16c 2 0x7ca174 b4a17c00 YES YES mov eax, dword ptr [esi + ecx*4 - 8]
0x7ca1ac 0x7ca16c 3 0x7ca178 aca17c00 YES YES mov eax, dword ptr [esi + ecx*4 - 0xc]
0x7ca1a4 0x7ca16c 4 0x7ca17c a4a17c00 YES YES mov eax, dword ptr [esi + ecx*4 - 0x10]
0x7ca19c 0x7ca16c 5 0x7ca180 9ca17c00 YES YES mov eax, dword ptr [esi + ecx*4 - 0x14]
0x7ca194 0x7ca16c 6 0x7ca184 94a17c00 YES YES mov eax, dword ptr [esi + ecx*4 - 0x18]
0x7ca1f0 0x7ca1d8 1 0x7ca1dc f0a17c00 YES YES mov al, byte ptr [esi]
0x7ca1fc 0x7ca1d8 2 0x7ca1e0 fca17c00 YES YES mov al, byte ptr [esi]
0x7ca210 0x7ca1d8 3 0x7ca1e4 10a27c00 YES YES mov al, byte ptr [esi]

All 12 targets have PE first byte equal to TSV first byte: 12/12. Full-row byte strings also agree 12/12.

## Region and signature counts

Distinct enclosing regions: 1
Region: 0x7ca090..0x7ca226
Distinct signatures: 2

Signature DIRECT_E8_CALL, count 6: 0x7ca19c, 0x7ca1a4, 0x7ca1ac, 0x7ca1b4, 0x7ca1bc, 0x7ca1cf.
Signature LOCAL_REGISTER_OR_STACK_ONLY, count 6: 0x7ca12c, 0x7ca150, 0x7ca194, 0x7ca1f0, 0x7ca1fc, 0x7ca210.

Second independent statistic:
Targets with any absolute global write: 0
Targets with any vtable-style indirect call: 0
Targets with neither: 12

## Window evidence

Each target emits its first sixteen corpus rows in result.txt Section 4. Representative windows:

0x7ca12c starts with and edx, ecx, then byte copies from esi to edi, shr ecx 2 and repeated jmp dword ptr [edx*4 + 0x7ca1d8]. Its window has one jmp row and no IAT match.

0x7ca1bc starts with mov eax, dword ptr [esi + ecx*4 - 4], followed by the paired store and the indirect jmp at 0x7ca1cf. Its window contains jmp dword ptr [edx*4 + 0x7ca1d8] and call 0xf07d1e7e, with no IAT match. The same six-row-store family holds for 0x7ca1a4, 0x7ca19c, 0x7ca1ac, 0x7ca1b4 and 0x7ca1bc.

0x7ca194 starts with mov eax, dword ptr [esi + ecx*4 - 0x18] and mov dword ptr [edi + ecx*4 - 0x18], eax. Its window contains one jmp row and no IAT match.

0x7ca1f0, 0x7ca1fc and 0x7ca210 start with mov al, byte ptr [esi] and mov byte ptr [edi], al. Their windows contain no call or jmp rows and no IAT match.

No window contains a resolved IAT DLL/function/hint triple. No window contains an absolute global write or a vtable-style indirect call. One direct E8 call row appears in the six DIRECT_E8_CALL windows: call 0xf07d1e7e at 0x7ca1d8, which has no IAT match.

## IAT resolution

The bounded PE import parse resolved 306 IAT addresses across 16 import descriptors. None of the call or jmp rows in the emitted 16-row windows matches a resolved IAT address. Therefore no shared IAT import call exists among the 12 targets.

## Fake controls

Slot-plus-one controls: 20/20 PASS. Every fake slot one byte past a real slot has no exact corpus row and is not an admitted target.
Target-plus-one controls: 12/12 PASS. Every fake target one byte past a real target has no exact corpus row.
Overall fake controls: PASS.

## Controls

Hashes and row count: PASS
PE and TSV bytes at all 12 targets: PASS
Fake controls: PASS
Static evidence decides: PASS

VERDICT H2
