# R297AF Card B - external vtable installer bodies independent check

## Invariants and method

- Static-only analysis on t628. gamemd.exe was not launched; no CR invariant, FACT_INDEX, gate config or four-piece file was touched.
- gamemd.exe sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- insn.tsv sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- TSV parsed into one address-sorted dict: 1392706 rows, 0 duplicate addresses, range 0x401000-0x7e038c.
- PE image base: 0x400000; sections: .text 0x401000-0x7e1000, .rdata 0x7e1000-0x812000, .data 0x812000-0xb79be4, .rsrc 0xb7a000-0xb93000, .detour 0xb93000-0xb96000.
- Ret anchors: nearest preceding and following TSV rows whose opcode is c3 or c2xx, verified against physical PE bytes; body = [prev+1, next].
- Capstone detail=True was used only on per-instruction small windows from TSV byte fields; no whole-.text detail disassembly was performed.

## Numbered checklist

1. PASS - gamemd.exe sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
2. PASS - insn.tsv sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
3. PASS - TSV address-sorted dict: 1392706 rows, 0 duplicate addresses, range 0x401000-0x7e038c
4. PASS - Positive control: bytes e8f1600000 at 0x40100a decode "call 0x407100"; target 0x407100
5. PASS - Negative control: byte 0x6d024e=139 (not c3), byte 0x6d024d=195
6. PASS - Ret-bounded body for 0x410174: prev ret 0x410166, next ret 0x4101b6, body [0x410167,0x4101b6]
12. PASS - Vtable immediate at 0x410174: decode "mov dword ptr [eax + 8], 0x7e1fbc"; vtables V1_7e1fbc
7. PASS - Ret-bounded body for 0x4101c2: prev ret 0x4101b6, next ret 0x4101eb, body [0x4101b7,0x4101eb]
13. PASS - Vtable immediate at 0x4101c2: decode "mov dword ptr [eax + 8], 0x7e1fbc"; vtables V1_7e1fbc
8. PASS - Ret-bounded body for 0x5be9bd: prev ret 0x5be9a4, next ret 0x5be9da, body [0x5be9a5,0x5be9da]
14. PASS - Vtable immediate at 0x5be9bd: decode "mov dword ptr [esi + 0x5518], 0x7e1fbc"; vtables V1_7e1fbc
9. PASS - Ret-bounded body for 0x5be9c7: prev ret 0x5be9a4, next ret 0x5be9da, body [0x5be9a5,0x5be9da]
15. PASS - Vtable immediate at 0x5be9c7: decode "mov dword ptr [esi], 0x7edfb4"; vtables V3_7edfb4
10. PASS - Ret-bounded body for 0x5be9cd: prev ret 0x5be9a4, next ret 0x5be9da, body [0x5be9a5,0x5be9da]
16. PASS - Vtable immediate at 0x5be9cd: decode "mov dword ptr [esi + 0x5518], 0x7edfac"; vtables V2_7edfac
11. PASS - Ret-bounded body for 0x6e8008: prev ret 0x6e7ff8, next ret 0x6e80ed, body [0x6e7ff9,0x6e80ed]
17. PASS - Vtable immediate at 0x6e8008: decode "mov dword ptr [eax + 8], 0x7e1fbc"; vtables V1_7e1fbc
18. FAIL - Full three-vtable layout at 0x410174: vtables ['V1_7e1fbc']; write disp ['0x0', '0x4', '0x8', '0xc', '0x10', '0x14', '0x18', '0x1c', '0x20']; ecx-defs 0; eax-defs 1
19. FAIL - Full three-vtable layout at 0x4101c2: vtables ['V1_7e1fbc']; write disp ['0x0', '0x4', '0x8', '0xc']; ecx-defs 0; eax-defs 1
20. PASS - Full three-vtable layout at 0x5be9bd: vtables ['V1_7e1fbc', 'V2_7edfac', 'V3_7edfb4']; write disp ['0x0', '0x5518']; ecx-defs 0; eax-defs 2
21. PASS - Full three-vtable layout at 0x5be9c7: vtables ['V1_7e1fbc', 'V2_7edfac', 'V3_7edfb4']; write disp ['0x0', '0x5518']; ecx-defs 0; eax-defs 2
22. PASS - Full three-vtable layout at 0x5be9cd: vtables ['V1_7e1fbc', 'V2_7edfac', 'V3_7edfb4']; write disp ['0x0', '0x5518']; ecx-defs 0; eax-defs 2
23. FAIL - Full three-vtable layout at 0x6e8008: vtables ['V1_7e1fbc']; write disp ['0x0', '0x4', '0x8', '0xc', '0x10', '0x14', '0x18', '0x1c', '0x20', '0x60', '0x98', '0x9c', '0xa0']; ecx-defs 7; eax-defs 1

## Detailed evidence by site
### Site 1: 0x410174 (body 0x410167-0x4101b6)

Raw bytes at site (16 bytes): c74008bc1f7e00c7400cb41f7e008948

Every instruction in the ret-bounded body (address, bytes, mnemonic, operands):

- 0x410167: 90 | nop 
- 0x410168: 90 | nop 
- 0x410169: 90 | nop 
- 0x41016a: 90 | nop 
- 0x41016b: 90 | nop 
- 0x41016c: 90 | nop 
- 0x41016d: 90 | nop 
- 0x41016e: 90 | nop 
- 0x41016f: 90 | nop 
- 0x410170: 8bc1 | mov eax, ecx
- 0x410172: 33c9 | xor ecx, ecx
- 0x410174: c74008bc1f7e00 | mov dword ptr [eax + 8], 0x7e1fbc
- 0x41017b: c7400cb41f7e00 | mov dword ptr [eax + 0xc], 0x7e1fb4
- 0x410182: 894818 | mov dword ptr [eax + 0x18], ecx
- 0x410185: 89481c | mov dword ptr [eax + 0x1c], ecx
- 0x410188: 884820 | mov byte ptr [eax + 0x20], cl
- 0x41018b: 8a4814 | mov cl, byte ptr [eax + 0x14]
- 0x41018e: 80e1f8 | and cl, 0xf8
- 0x410191: c74010ffffffff | mov dword ptr [eax + 0x10], 0xffffffff
- 0x410198: c700501f7e00 | mov dword ptr [eax], 0x7e1f50
- 0x41019e: c74004341f7e00 | mov dword ptr [eax + 4], 0x7e1f34
- 0x4101a5: c740082c1f7e00 | mov dword ptr [eax + 8], 0x7e1f2c
- 0x4101ac: c7400c241f7e00 | mov dword ptr [eax + 0xc], 0x7e1f24
- 0x4101b3: 884814 | mov byte ptr [eax + 0x14], cl
- 0x4101b6: c3 | ret 

Memory writes (address, mnemonic, operands, base, index, disp):

- 0x410174 mov dword ptr [eax + 8], 0x7e1fbc | base=19 index=0 disp=0x8
- 0x41017b mov dword ptr [eax + 0xc], 0x7e1fb4 | base=19 index=0 disp=0xc
- 0x410182 mov dword ptr [eax + 0x18], ecx | base=19 index=0 disp=0x18
- 0x410185 mov dword ptr [eax + 0x1c], ecx | base=19 index=0 disp=0x1c
- 0x410188 mov byte ptr [eax + 0x20], cl | base=19 index=0 disp=0x20
- 0x410191 mov dword ptr [eax + 0x10], 0xffffffff | base=19 index=0 disp=0x10
- 0x410198 mov dword ptr [eax], 0x7e1f50 | base=19 index=0 disp=0x0
- 0x41019e mov dword ptr [eax + 4], 0x7e1f34 | base=19 index=0 disp=0x4
- 0x4101a5 mov dword ptr [eax + 8], 0x7e1f2c | base=19 index=0 disp=0x8
- 0x4101ac mov dword ptr [eax + 0xc], 0x7e1f24 | base=19 index=0 disp=0xc
- 0x4101b3 mov byte ptr [eax + 0x14], cl | base=19 index=0 disp=0x14

Register definitions by mov:

- 0x410170 mov eax, ecx
- 0x41018b mov cl, byte ptr [eax + 0x14]

Direct E8/E9 calls/jumps and indirect calls:

- none

Edges resolved into any body entry:

- none

Corpus-wide direct callers of this body entry:

- none

### Site 2: 0x4101c2 (body 0x4101b7-0x4101eb)

Raw bytes at site (16 bytes): c74008bc1f7e00c7400cb41f7e00c700

Every instruction in the ret-bounded body (address, bytes, mnemonic, operands):

- 0x4101b7: 90 | nop 
- 0x4101b8: 90 | nop 
- 0x4101b9: 90 | nop 
- 0x4101ba: 90 | nop 
- 0x4101bb: 90 | nop 
- 0x4101bc: 90 | nop 
- 0x4101bd: 90 | nop 
- 0x4101be: 90 | nop 
- 0x4101bf: 90 | nop 
- 0x4101c0: 8bc1 | mov eax, ecx
- 0x4101c2: c74008bc1f7e00 | mov dword ptr [eax + 8], 0x7e1fbc
- 0x4101c9: c7400cb41f7e00 | mov dword ptr [eax + 0xc], 0x7e1fb4
- 0x4101d0: c700501f7e00 | mov dword ptr [eax], 0x7e1f50
- 0x4101d6: c74004341f7e00 | mov dword ptr [eax + 4], 0x7e1f34
- 0x4101dd: c740082c1f7e00 | mov dword ptr [eax + 8], 0x7e1f2c
- 0x4101e4: c7400c241f7e00 | mov dword ptr [eax + 0xc], 0x7e1f24
- 0x4101eb: c20400 | ret 4

Memory writes (address, mnemonic, operands, base, index, disp):

- 0x4101c2 mov dword ptr [eax + 8], 0x7e1fbc | base=19 index=0 disp=0x8
- 0x4101c9 mov dword ptr [eax + 0xc], 0x7e1fb4 | base=19 index=0 disp=0xc
- 0x4101d0 mov dword ptr [eax], 0x7e1f50 | base=19 index=0 disp=0x0
- 0x4101d6 mov dword ptr [eax + 4], 0x7e1f34 | base=19 index=0 disp=0x4
- 0x4101dd mov dword ptr [eax + 8], 0x7e1f2c | base=19 index=0 disp=0x8
- 0x4101e4 mov dword ptr [eax + 0xc], 0x7e1f24 | base=19 index=0 disp=0xc

Register definitions by mov:

- 0x4101c0 mov eax, ecx

Direct E8/E9 calls/jumps and indirect calls:

- none

Edges resolved into any body entry:

- none

Corpus-wide direct callers of this body entry:

- none

### Site 3: 0x5be9bd (body 0x5be9a5-0x5be9da)

Raw bytes at site (16 bytes): c78618550000bc1f7e00c706b4df7e00

Every instruction in the ret-bounded body (address, bytes, mnemonic, operands):

- 0x5be9a7: 90 | nop 
- 0x5be9a8: 90 | nop 
- 0x5be9a9: 90 | nop 
- 0x5be9aa: 90 | nop 
- 0x5be9ab: 90 | nop 
- 0x5be9ac: 90 | nop 
- 0x5be9ad: 90 | nop 
- 0x5be9ae: 90 | nop 
- 0x5be9af: 90 | nop 
- 0x5be9b0: 8b442404 | mov eax, dword ptr [esp + 4]
- 0x5be9b4: 56 | push esi
- 0x5be9b5: 8bf1 | mov esi, ecx
- 0x5be9b7: 50 | push eax
- 0x5be9b8: e863650e00 | call 0x6a4f20
- 0x5be9bd: c78618550000bc1f7e00 | mov dword ptr [esi + 0x5518], 0x7e1fbc
- 0x5be9c7: c706b4df7e00 | mov dword ptr [esi], 0x7edfb4
- 0x5be9cd: c78618550000acdf7e00 | mov dword ptr [esi + 0x5518], 0x7edfac
- 0x5be9d7: 8bc6 | mov eax, esi
- 0x5be9d9: 5e | pop esi
- 0x5be9da: c20400 | ret 4

Memory writes (address, mnemonic, operands, base, index, disp):

- 0x5be9bd mov dword ptr [esi + 0x5518], 0x7e1fbc | base=29 index=0 disp=0x5518
- 0x5be9c7 mov dword ptr [esi], 0x7edfb4 | base=29 index=0 disp=0x0
- 0x5be9cd mov dword ptr [esi + 0x5518], 0x7edfac | base=29 index=0 disp=0x5518

Register definitions by mov:

- 0x5be9b0 mov eax, dword ptr [esp + 4]
- 0x5be9b5 mov esi, ecx
- 0x5be9d7 mov eax, esi

Direct E8/E9 calls/jumps and indirect calls:

- 0x5be9b8 call 0x6a4f20

Edges resolved into any body entry:

- none

Corpus-wide direct callers of this body entry:

- none

### Site 4: 0x5be9c7 (body 0x5be9a5-0x5be9da)

Raw bytes at site (16 bytes): c706b4df7e00c78618550000acdf7e00

Every instruction in the ret-bounded body (address, bytes, mnemonic, operands):

- 0x5be9a7: 90 | nop 
- 0x5be9a8: 90 | nop 
- 0x5be9a9: 90 | nop 
- 0x5be9aa: 90 | nop 
- 0x5be9ab: 90 | nop 
- 0x5be9ac: 90 | nop 
- 0x5be9ad: 90 | nop 
- 0x5be9ae: 90 | nop 
- 0x5be9af: 90 | nop 
- 0x5be9b0: 8b442404 | mov eax, dword ptr [esp + 4]
- 0x5be9b4: 56 | push esi
- 0x5be9b5: 8bf1 | mov esi, ecx
- 0x5be9b7: 50 | push eax
- 0x5be9b8: e863650e00 | call 0x6a4f20
- 0x5be9bd: c78618550000bc1f7e00 | mov dword ptr [esi + 0x5518], 0x7e1fbc
- 0x5be9c7: c706b4df7e00 | mov dword ptr [esi], 0x7edfb4
- 0x5be9cd: c78618550000acdf7e00 | mov dword ptr [esi + 0x5518], 0x7edfac
- 0x5be9d7: 8bc6 | mov eax, esi
- 0x5be9d9: 5e | pop esi
- 0x5be9da: c20400 | ret 4

Memory writes (address, mnemonic, operands, base, index, disp):

- 0x5be9bd mov dword ptr [esi + 0x5518], 0x7e1fbc | base=29 index=0 disp=0x5518
- 0x5be9c7 mov dword ptr [esi], 0x7edfb4 | base=29 index=0 disp=0x0
- 0x5be9cd mov dword ptr [esi + 0x5518], 0x7edfac | base=29 index=0 disp=0x5518

Register definitions by mov:

- 0x5be9b0 mov eax, dword ptr [esp + 4]
- 0x5be9b5 mov esi, ecx
- 0x5be9d7 mov eax, esi

Direct E8/E9 calls/jumps and indirect calls:

- 0x5be9b8 call 0x6a4f20

Edges resolved into any body entry:

- none

Corpus-wide direct callers of this body entry:

- none

### Site 5: 0x5be9cd (body 0x5be9a5-0x5be9da)

Raw bytes at site (16 bytes): c78618550000acdf7e008bc65ec20400

Every instruction in the ret-bounded body (address, bytes, mnemonic, operands):

- 0x5be9a7: 90 | nop 
- 0x5be9a8: 90 | nop 
- 0x5be9a9: 90 | nop 
- 0x5be9aa: 90 | nop 
- 0x5be9ab: 90 | nop 
- 0x5be9ac: 90 | nop 
- 0x5be9ad: 90 | nop 
- 0x5be9ae: 90 | nop 
- 0x5be9af: 90 | nop 
- 0x5be9b0: 8b442404 | mov eax, dword ptr [esp + 4]
- 0x5be9b4: 56 | push esi
- 0x5be9b5: 8bf1 | mov esi, ecx
- 0x5be9b7: 50 | push eax
- 0x5be9b8: e863650e00 | call 0x6a4f20
- 0x5be9bd: c78618550000bc1f7e00 | mov dword ptr [esi + 0x5518], 0x7e1fbc
- 0x5be9c7: c706b4df7e00 | mov dword ptr [esi], 0x7edfb4
- 0x5be9cd: c78618550000acdf7e00 | mov dword ptr [esi + 0x5518], 0x7edfac
- 0x5be9d7: 8bc6 | mov eax, esi
- 0x5be9d9: 5e | pop esi
- 0x5be9da: c20400 | ret 4

Memory writes (address, mnemonic, operands, base, index, disp):

- 0x5be9bd mov dword ptr [esi + 0x5518], 0x7e1fbc | base=29 index=0 disp=0x5518
- 0x5be9c7 mov dword ptr [esi], 0x7edfb4 | base=29 index=0 disp=0x0
- 0x5be9cd mov dword ptr [esi + 0x5518], 0x7edfac | base=29 index=0 disp=0x5518

Register definitions by mov:

- 0x5be9b0 mov eax, dword ptr [esp + 4]
- 0x5be9b5 mov esi, ecx
- 0x5be9d7 mov eax, esi

Direct E8/E9 calls/jumps and indirect calls:

- 0x5be9b8 call 0x6a4f20

Edges resolved into any body entry:

- none

Corpus-wide direct callers of this body entry:

- none

### Site 6: 0x6e8008 (body 0x6e7ff9-0x6e80ed)

Raw bytes at site (16 bytes): c74008bc1f7e00c7400cb41f7e008b4a

Every instruction in the ret-bounded body (address, bytes, mnemonic, operands):

- 0x6e7ff9: 90 | nop 
- 0x6e7ffa: 90 | nop 
- 0x6e7ffb: 90 | nop 
- 0x6e7ffc: 90 | nop 
- 0x6e7ffd: 90 | nop 
- 0x6e7ffe: 90 | nop 
- 0x6e7fff: 90 | nop 
- 0x6e8000: 8b542404 | mov edx, dword ptr [esp + 4]
- 0x6e8004: 8bc1 | mov eax, ecx
- 0x6e8006: 56 | push esi
- 0x6e8007: 57 | push edi
- 0x6e8008: c74008bc1f7e00 | mov dword ptr [eax + 8], 0x7e1fbc
- 0x6e800f: c7400cb41f7e00 | mov dword ptr [eax + 0xc], 0x7e1fb4
- 0x6e8016: 8b4a10 | mov ecx, dword ptr [edx + 0x10]
- 0x6e8019: 8d7224 | lea esi, [edx + 0x24]
- 0x6e801c: 894810 | mov dword ptr [eax + 0x10], ecx
- 0x6e801f: 8a4a14 | mov cl, byte ptr [edx + 0x14]
- 0x6e8022: 884814 | mov byte ptr [eax + 0x14], cl
- 0x6e8025: 8b4a18 | mov ecx, dword ptr [edx + 0x18]
- 0x6e8028: 894818 | mov dword ptr [eax + 0x18], ecx
- 0x6e802b: 8b4a1c | mov ecx, dword ptr [edx + 0x1c]
- 0x6e802e: 89481c | mov dword ptr [eax + 0x1c], ecx
- 0x6e8031: 8a4a20 | mov cl, byte ptr [edx + 0x20]
- 0x6e8034: 884820 | mov byte ptr [eax + 0x20], cl
- 0x6e8037: 8d7824 | lea edi, [eax + 0x24]
- 0x6e803a: b906000000 | mov ecx, 6
- 0x6e803f: c700501f7e00 | mov dword ptr [eax], 0x7e1f50
- 0x6e8045: c74004341f7e00 | mov dword ptr [eax + 4], 0x7e1f34
- 0x6e804c: c740082c1f7e00 | mov dword ptr [eax + 8], 0x7e1f2c
- 0x6e8053: c7400c241f7e00 | mov dword ptr [eax + 0xc], 0x7e1f24
- 0x6e805a: f3a5 | rep movsd dword ptr es:[edi], dword ptr [esi]
- 0x6e805c: a4 | movsb byte ptr es:[edi], byte ptr [esi]
- 0x6e805d: 8d723d | lea esi, [edx + 0x3d]
- 0x6e8060: 8d783d | lea edi, [eax + 0x3d]
- 0x6e8063: b908000000 | mov ecx, 8
- 0x6e8068: f3a5 | rep movsd dword ptr es:[edi], dword ptr [esi]
- 0x6e806a: 8b4a60 | mov ecx, dword ptr [edx + 0x60]
- 0x6e806d: 8d7264 | lea esi, [edx + 0x64]
- 0x6e8070: 894860 | mov dword ptr [eax + 0x60], ecx
- 0x6e8073: 8d7864 | lea edi, [eax + 0x64]
- 0x6e8076: b90c000000 | mov ecx, 0xc
- 0x6e807b: f3a5 | rep movsd dword ptr es:[edi], dword ptr [esi]
- 0x6e807d: a4 | movsb byte ptr es:[edi], byte ptr [esi]
- 0x6e807e: c70080467f00 | mov dword ptr [eax], 0x7f4680
- 0x6e8084: c7400464467f00 | mov dword ptr [eax + 4], 0x7f4664
- 0x6e808b: c740085c467f00 | mov dword ptr [eax + 8], 0x7f465c
- 0x6e8092: c7400c54467f00 | mov dword ptr [eax + 0xc], 0x7f4654
- 0x6e8099: 8bb298000000 | mov esi, dword ptr [edx + 0x98]
- 0x6e809f: 8d88a4000000 | lea ecx, [eax + 0xa4]
- 0x6e80a5: 89b098000000 | mov dword ptr [eax + 0x98], esi
- 0x6e80ab: 8bb29c000000 | mov esi, dword ptr [edx + 0x9c]
- 0x6e80b1: 89b09c000000 | mov dword ptr [eax + 0x9c], esi
- 0x6e80b7: 8bb2a0000000 | mov esi, dword ptr [edx + 0xa0]
- 0x6e80bd: 8bb89c000000 | mov edi, dword ptr [eax + 0x9c]
- 0x6e80c3: 89b0a0000000 | mov dword ptr [eax + 0xa0], esi
- 0x6e80c9: 33f6 | xor esi, esi
- 0x6e80cb: 85ff | test edi, edi
- 0x6e80cd: 7e1c | jle 0x6e80eb
- 0x6e80cf: 2bd0 | sub edx, eax
- 0x6e80d1: 8b3c0a | mov edi, dword ptr [edx + ecx]
- 0x6e80d4: 46 | inc esi
- 0x6e80d5: 8939 | mov dword ptr [ecx], edi
- 0x6e80d7: 8b7c0a04 | mov edi, dword ptr [edx + ecx + 4]
- 0x6e80db: 897904 | mov dword ptr [ecx + 4], edi
- 0x6e80de: 8bb89c000000 | mov edi, dword ptr [eax + 0x9c]
- 0x6e80e4: 83c108 | add ecx, 8
- 0x6e80e7: 3bf7 | cmp esi, edi
- 0x6e80e9: 7ce6 | jl 0x6e80d1
- 0x6e80eb: 5f | pop edi
- 0x6e80ec: 5e | pop esi
- 0x6e80ed: c20400 | ret 4

Memory writes (address, mnemonic, operands, base, index, disp):

- 0x6e8008 mov dword ptr [eax + 8], 0x7e1fbc | base=19 index=0 disp=0x8
- 0x6e800f mov dword ptr [eax + 0xc], 0x7e1fb4 | base=19 index=0 disp=0xc
- 0x6e801c mov dword ptr [eax + 0x10], ecx | base=19 index=0 disp=0x10
- 0x6e8022 mov byte ptr [eax + 0x14], cl | base=19 index=0 disp=0x14
- 0x6e8028 mov dword ptr [eax + 0x18], ecx | base=19 index=0 disp=0x18
- 0x6e802e mov dword ptr [eax + 0x1c], ecx | base=19 index=0 disp=0x1c
- 0x6e8034 mov byte ptr [eax + 0x20], cl | base=19 index=0 disp=0x20
- 0x6e803f mov dword ptr [eax], 0x7e1f50 | base=19 index=0 disp=0x0
- 0x6e8045 mov dword ptr [eax + 4], 0x7e1f34 | base=19 index=0 disp=0x4
- 0x6e804c mov dword ptr [eax + 8], 0x7e1f2c | base=19 index=0 disp=0x8
- 0x6e8053 mov dword ptr [eax + 0xc], 0x7e1f24 | base=19 index=0 disp=0xc
- 0x6e805a rep movsd dword ptr es:[edi], dword ptr [esi] | base=23 index=0 disp=0x0
- 0x6e805c movsb byte ptr es:[edi], byte ptr [esi] | base=23 index=0 disp=0x0
- 0x6e8068 rep movsd dword ptr es:[edi], dword ptr [esi] | base=23 index=0 disp=0x0
- 0x6e8070 mov dword ptr [eax + 0x60], ecx | base=19 index=0 disp=0x60
- 0x6e807b rep movsd dword ptr es:[edi], dword ptr [esi] | base=23 index=0 disp=0x0
- 0x6e807d movsb byte ptr es:[edi], byte ptr [esi] | base=23 index=0 disp=0x0
- 0x6e807e mov dword ptr [eax], 0x7f4680 | base=19 index=0 disp=0x0
- 0x6e8084 mov dword ptr [eax + 4], 0x7f4664 | base=19 index=0 disp=0x4
- 0x6e808b mov dword ptr [eax + 8], 0x7f465c | base=19 index=0 disp=0x8
- 0x6e8092 mov dword ptr [eax + 0xc], 0x7f4654 | base=19 index=0 disp=0xc
- 0x6e80a5 mov dword ptr [eax + 0x98], esi | base=19 index=0 disp=0x98
- 0x6e80b1 mov dword ptr [eax + 0x9c], esi | base=19 index=0 disp=0x9c
- 0x6e80c3 mov dword ptr [eax + 0xa0], esi | base=19 index=0 disp=0xa0
- 0x6e80d5 mov dword ptr [ecx], edi | base=22 index=0 disp=0x0
- 0x6e80db mov dword ptr [ecx + 4], edi | base=22 index=0 disp=0x4

Register definitions by mov:

- 0x6e8000 mov edx, dword ptr [esp + 4]
- 0x6e8004 mov eax, ecx
- 0x6e8016 mov ecx, dword ptr [edx + 0x10]
- 0x6e801f mov cl, byte ptr [edx + 0x14]
- 0x6e8025 mov ecx, dword ptr [edx + 0x18]
- 0x6e802b mov ecx, dword ptr [edx + 0x1c]
- 0x6e8031 mov cl, byte ptr [edx + 0x20]
- 0x6e803a mov ecx, 6
- 0x6e8063 mov ecx, 8
- 0x6e806a mov ecx, dword ptr [edx + 0x60]
- 0x6e8076 mov ecx, 0xc
- 0x6e8099 mov esi, dword ptr [edx + 0x98]
- 0x6e80ab mov esi, dword ptr [edx + 0x9c]
- 0x6e80b7 mov esi, dword ptr [edx + 0xa0]
- 0x6e80bd mov edi, dword ptr [eax + 0x9c]
- 0x6e80d1 mov edi, dword ptr [edx + ecx]
- 0x6e80d7 mov edi, dword ptr [edx + ecx + 4]
- 0x6e80de mov edi, dword ptr [eax + 0x9c]

Direct E8/E9 calls/jumps and indirect calls:

- none

Edges resolved into any body entry:

- none

Corpus-wide direct callers of this body entry:

- none

## Grouping by vtable values and write offsets

- sites ['0x410174']: vtables ['V1_7e1fbc']; write (base,disp) [('19', '0x8'), ('19', '0xc'), ('19', '0x18'), ('19', '0x1c'), ('19', '0x20'), ('19', '0x10'), ('19', '0x0'), ('19', '0x4'), ('19', '0x8'), ('19', '0xc'), ('19', '0x14')]
- sites ['0x4101c2']: vtables ['V1_7e1fbc']; write (base,disp) [('19', '0x8'), ('19', '0xc'), ('19', '0x0'), ('19', '0x4'), ('19', '0x8'), ('19', '0xc')]
- sites ['0x5be9bd', '0x5be9c7', '0x5be9cd']: vtables ['V1_7e1fbc', 'V2_7edfac', 'V3_7edfb4']; write (base,disp) [('29', '0x5518'), ('29', '0x0'), ('29', '0x5518')]
- sites ['0x6e8008']: vtables ['V1_7e1fbc']; write (base,disp) [('19', '0x8'), ('19', '0xc'), ('19', '0x10'), ('19', '0x14'), ('19', '0x18'), ('19', '0x1c'), ('19', '0x20'), ('19', '0x0'), ('19', '0x4'), ('19', '0x8'), ('19', '0xc'), ('23', '0x0'), ('23', '0x0'), ('23', '0x0'), ('19', '0x60'), ('23', '0x0'), ('23', '0x0'), ('19', '0x0'), ('19', '0x4'), ('19', '0x8'), ('19', '0xc'), ('19', '0x98'), ('19', '0x9c'), ('19', '0xa0'), ('22', '0x0'), ('22', '0x4')]

## Verdict

H2 - H2: 0x410174/0x4101c2 write V1/V3 at eax+8/eax+0xc and immediately overwrite eax+8 with other vtables, not the 0x5518/0x0 three-vtable layout; 0x5be9xx sites write V1/V2/V3 at esi+0x5518/esi+0x0 but include a preceding call; 0x6e8008 writes V1/V3 at eax+8/eax+0xc while copying fields from an existing object pointer edx=[esp+4]. The six sites are not six independent constructors of the same layout.
