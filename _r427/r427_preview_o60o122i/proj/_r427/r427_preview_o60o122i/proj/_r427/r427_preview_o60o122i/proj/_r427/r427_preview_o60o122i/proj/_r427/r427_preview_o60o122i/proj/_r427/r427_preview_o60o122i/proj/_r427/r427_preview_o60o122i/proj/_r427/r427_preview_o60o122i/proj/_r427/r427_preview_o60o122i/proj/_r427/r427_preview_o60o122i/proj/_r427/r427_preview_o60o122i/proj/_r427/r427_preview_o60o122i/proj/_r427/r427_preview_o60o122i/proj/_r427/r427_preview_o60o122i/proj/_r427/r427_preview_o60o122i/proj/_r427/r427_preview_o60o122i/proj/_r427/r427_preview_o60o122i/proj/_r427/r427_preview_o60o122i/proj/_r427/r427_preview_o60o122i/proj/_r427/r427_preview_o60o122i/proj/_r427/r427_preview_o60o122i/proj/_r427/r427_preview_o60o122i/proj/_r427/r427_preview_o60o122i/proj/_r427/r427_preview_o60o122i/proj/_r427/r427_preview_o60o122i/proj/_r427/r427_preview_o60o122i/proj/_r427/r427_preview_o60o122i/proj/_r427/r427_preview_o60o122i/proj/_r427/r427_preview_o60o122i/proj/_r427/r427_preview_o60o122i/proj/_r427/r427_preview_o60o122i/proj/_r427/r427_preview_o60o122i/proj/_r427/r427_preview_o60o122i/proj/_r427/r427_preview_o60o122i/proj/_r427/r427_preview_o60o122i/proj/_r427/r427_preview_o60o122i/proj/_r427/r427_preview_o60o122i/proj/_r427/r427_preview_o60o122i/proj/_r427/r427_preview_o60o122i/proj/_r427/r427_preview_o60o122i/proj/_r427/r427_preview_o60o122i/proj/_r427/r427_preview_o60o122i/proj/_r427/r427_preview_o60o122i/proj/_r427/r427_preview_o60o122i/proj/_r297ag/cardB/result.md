# R297AG Card B - objects used by the two global publication readers

## Provenance
- binary ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- corpus _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- ImageBase 0x400000 sections .text@0x401000, .rdata@0x7e1000, .data@0x812000, .rsrc@0xb7a000, .detour@0xb93000
- TSV rows 1392706 single-pass sorted dict

## Reader bodies (ret-bounded, full instruction listing)
### R1 0x6379b4..0x637a01 rows=30 bytes=78
- 0x6379b4: 90                   nop      
- 0x6379b5: 90                   nop      
- 0x6379b6: 90                   nop      
- 0x6379b7: 90                   nop      
- 0x6379b8: 90                   nop      
- 0x6379b9: 90                   nop      
- 0x6379ba: 90                   nop      
- 0x6379bb: 90                   nop      
- 0x6379bc: 90                   nop      
- 0x6379bd: 90                   nop      
- 0x6379be: 90                   nop      
- 0x6379bf: 90                   nop      
- 0x6379c0: a0f44cac00           mov      al, byte ptr [0xac4cf4]
- 0x6379c5: 84c0                 test     al, al
- 0x6379c7: 7538                 jne      0x637a01
- 0x6379c9: a1e0718800           mov      eax, dword ptr [0x8871e0]
- 0x6379ce: c605f44cac0001       mov      byte ptr [0xac4cf4], 1
- 0x6379d5: 6a00                 push     0
- 0x6379d7: ba00200000           mov      edx, 0x2000
- 0x6379dc: 8b88d4010000         mov      ecx, dword ptr [eax + 0x1d4]
- 0x6379e2: 680000803f           push     0x3f800000
- 0x6379e7: e8348f1100           call     0x750920 | call_target=0x750920
- 0x6379ec: 8b0d804bac00         mov      ecx, dword ptr [0xac4b80]
- 0x6379f2: 85c9                 test     ecx, ecx
- 0x6379f4: 740b                 je       0x637a01
- 0x6379f6: 8b11                 mov      edx, dword ptr [ecx]
- 0x6379f8: 6a00                 push     0
- 0x6379fa: 68c7110000           push     0x11c7
- 0x6379ff: ff12                 call     dword ptr [edx] | call_target=dword ptr [edx]
- 0x637a01: c3                   ret      

### R2 0x637a02..0x637a9a rows=58 bytes=153
- 0x637a02: 90                   nop      
- 0x637a03: 90                   nop      
- 0x637a04: 90                   nop      
- 0x637a05: 90                   nop      
- 0x637a06: 90                   nop      
- 0x637a07: 90                   nop      
- 0x637a08: 90                   nop      
- 0x637a09: 90                   nop      
- 0x637a0a: 90                   nop      
- 0x637a0b: 90                   nop      
- 0x637a0c: 90                   nop      
- 0x637a0d: 90                   nop      
- 0x637a0e: 90                   nop      
- 0x637a0f: 90                   nop      
- 0x637a10: a0f44cac00           mov      al, byte ptr [0xac4cf4]
- 0x637a15: 83ec70               sub      esp, 0x70
- 0x637a18: 53                   push     ebx
- 0x637a19: 33db                 xor      ebx, ebx
- 0x637a1b: 56                   push     esi
- 0x637a1c: 3ac3                 cmp      al, bl
- 0x637a1e: 57                   push     edi
- 0x637a1f: 7473                 je       0x637a94
- 0x637a21: a14c3da800           mov      eax, dword ptr [0xa83d4c]
- 0x637a26: 6a2b                 push     0x2b
- 0x637a28: 8b4830               mov      ecx, dword ptr [eax + 0x30]
- 0x637a2b: 51                   push     ecx
- 0x637a2c: 8d4c2414             lea      ecx, [esp + 0x14]
- 0x637a30: e88bece8ff           call     0x4c66c0 | call_target=0x4c66c0
- 0x637a35: 83ec70               sub      esp, 0x70
- 0x637a38: b91b000000           mov      ecx, 0x1b
- 0x637a3d: 8d74247c             lea      esi, [esp + 0x7c]
- 0x637a41: 8bfc                 mov      edi, esp
- 0x637a43: f3a5                 rep movsd dword ptr es:[edi], dword ptr [esi]
- 0x637a45: 66a5                 movsw    word ptr es:[edi], word ptr [esi]
- 0x637a47: a4                   movsb    byte ptr es:[edi], byte ptr [esi]
- 0x637a48: e873a70100           call     0x6521c0 | call_target=0x6521c0
- 0x637a4d: a1e0718800           mov      eax, dword ptr [0x8871e0]
- 0x637a52: 891dcc4cac00         mov      dword ptr [0xac4ccc], ebx
- 0x637a58: 891d384cac00         mov      dword ptr [0xac4c38], ebx
- 0x637a5e: 891df04bac00         mov      dword ptr [0xac4bf0], ebx
- 0x637a64: 881df44cac00         mov      byte ptr [0xac4cf4], bl
- 0x637a6a: 8b88e0010000         mov      ecx, dword ptr [eax + 0x1e0]
- 0x637a70: 53                   push     ebx
- 0x637a71: ba00200000           mov      edx, 0x2000
- 0x637a76: 680000803f           push     0x3f800000
- 0x637a7b: e8a08e1100           call     0x750920 | call_target=0x750920
- 0x637a80: 8b0d804bac00         mov      ecx, dword ptr [0xac4b80]
- 0x637a86: 3bcb                 cmp      ecx, ebx
- 0x637a88: 740a                 je       0x637a94
- 0x637a8a: 8b11                 mov      edx, dword ptr [ecx]
- 0x637a8c: 53                   push     ebx
- 0x637a8d: 68c8110000           push     0x11c8
- 0x637a92: ff12                 call     dword ptr [edx] | call_target=dword ptr [edx]
- 0x637a94: 5f                   pop      edi
- 0x637a95: 5e                   pop      esi
- 0x637a96: 5b                   pop      ebx
- 0x637a97: 83c470               add      esp, 0x70
- 0x637a9a: c3                   ret      

## ecx/edx dataflow from 0xac4b80 load
### R1
- ecx-access     0x6379dc: 8b88d4010000         mov      ecx, dword ptr [eax + 0x1d4]
- ecx-access     0x6379ec: 8b0d804bac00         mov      ecx, dword ptr [0xac4b80]
- ecx-access     0x6379f2: 85c9                 test     ecx, ecx
- ecx-access     0x6379f6: 8b11                 mov      edx, dword ptr [ecx]
- edx<-ecx       0x6379f6: 8b11                 mov      edx, dword ptr [ecx]
- indirect-call  0x6379ff: ff12                 call     dword ptr [edx]
### R2
- ecx-access     0x637a28: 8b4830               mov      ecx, dword ptr [eax + 0x30]
- ecx-access     0x637a38: b91b000000           mov      ecx, 0x1b
- ecx-access     0x637a6a: 8b88e0010000         mov      ecx, dword ptr [eax + 0x1e0]
- ecx-access     0x637a80: 8b0d804bac00         mov      ecx, dword ptr [0xac4b80]
- ecx-access     0x637a86: 3bcb                 cmp      ecx, ebx
- ecx-access     0x637a8a: 8b11                 mov      edx, dword ptr [ecx]
- edx<-ecx       0x637a8a: 8b11                 mov      edx, dword ptr [ecx]
- indirect-call  0x637a92: ff12                 call     dword ptr [edx]

## Event-id constants
- R1: [(6519290, '0x6379fa: 68c7110000           push     0x11c7')]
- R2: [(6519437, '0x637a8d: 68c8110000           push     0x11c8')]

## Callee bodies
### callee 0x750920 0x750920..0x750931 rows=8 bytes=20 ret=ret imm16=0x8
- first_ten:
  - 0x750920: 51                   push     ecx
  - 0x750921: a0ac648400           mov      al, byte ptr [0x8464ac]
  - 0x750926: 89542400             mov      dword ptr [esp], edx
  - 0x75092a: 84c0                 test     al, al
  - 0x75092c: 7506                 jne      0x750934
  - 0x75092e: 33c0                 xor      eax, eax
  - 0x750930: 59                   pop      ecx
  - 0x750931: c20800               ret      8
- direct_E8 (0): []
- FF15_imports (0): []
- entry_ecx_use: ['0x750920: 51                   push     ecx', '0x750930: 59                   pop      ecx']
- entry_stack_use: ['0x750926: 89542400             mov      dword ptr [esp], edx']

### callee 0x4c66c0 0x4c66c0..0x4c66fe rows=22 bytes=65 ret=ret imm16=0x8
- first_ten:
  - 0x4c66c0: 53                   push     ebx
  - 0x4c66c1: 8b5c240c             mov      ebx, dword ptr [esp + 0xc]
  - 0x4c66c5: 8bc3                 mov      eax, ebx
  - 0x4c66c7: 56                   push     esi
  - 0x4c66c8: 25ff000000           and      eax, 0xff
  - 0x4c66cd: 8bf1                 mov      esi, ecx
  - 0x4c66cf: 8b0c851c098200       mov      ecx, dword ptr [eax*4 + 0x82091c]
  - 0x4c66d6: 51                   push     ecx
  - 0x4c66d7: 68f00b8200           push     0x820bf0
  - 0x4c66dc: e8ff01f4ff           call     0x4068e0
- direct_E8 (1): [('0x4c66dc', '0x4068e0')]
- FF15_imports (0): []
- entry_ecx_use: ['0x4c66cd: 8bf1                 mov      esi, ecx', '0x4c66cf: 8b0c851c098200       mov      ecx, dword ptr [eax*4 + 0x82091c]', '0x4c66d6: 51                   push     ecx']
- entry_stack_use: ['0x4c66c1: 8b5c240c             mov      ebx, dword ptr [esp + 0xc]']

### callee 0x6521c0 0x6521c0..0x652227 rows=30 bytes=106 ret=ret imm16=0x70
- first_ten:
  - 0x6521c0: a184eda800           mov      eax, dword ptr [0xa8ed84]
  - 0x6521c5: 89442407             mov      dword ptr [esp + 7], eax
  - 0x6521c9: a1c802a800           mov      eax, dword ptr [0xa802c8]
  - 0x6521ce: 3d80000000           cmp      eax, 0x80
  - 0x6521d3: 7d55                 jge      0x65222a
  - 0x6521d5: a1d002a800           mov      eax, dword ptr [0xa802d0]
  - 0x6521da: 56                   push     esi
  - 0x6521db: 57                   push     edi
  - 0x6521dc: 8d74240c             lea      esi, [esp + 0xc]
  - 0x6521e0: 8d0cc0               lea      ecx, [eax + eax*8]
- direct_E8 (0): []
- FF15_imports (1): [('0x6521f7', '0x7e1530', 'WINMM.dll!timeGetTime')]
- entry_ecx_use: ['0x6521e0: 8d0cc0               lea      ecx, [eax + eax*8]']
- entry_stack_use: ['0x6521c5: 89442407             mov      dword ptr [esp + 7], eax', '0x6521dc: 8d74240c             lea      esi, [esp + 0xc]']

## Call-site this/argument analysis (reader-level confirmed)
- R1 call 0x750920 @0x6379e7 global_load@0x6379ec before=True ecx_src=0x6379dc: 8b88d4010000         mov      ecx, dword ptr [eax + 0x1d4] verdict=PASS
- R2 call 0x4c66c0 @0x637a30 global_load@0x637a80 before=True ecx_src=0x637a2c: 8d4c2414             lea      ecx, [esp + 0x14] verdict=PASS
- R2 call 0x6521c0 @0x637a48 global_load@0x637a80 before=True ecx_src=0x637a38: b91b000000           mov      ecx, 0x1b verdict=PASS
- R2 call 0x750920 @0x637a7b global_load@0x637a80 before=True ecx_src=0x637a6a: 8b88e0010000         mov      ecx, dword ptr [eax + 0x1e0] verdict=PASS

## Controls recap
- PASS BIN_SHA256 :: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- PASS TSV_SHA256 :: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- PASS TSV_PARSE :: rows=1392706 min=0x401000 max=0x7e038c
- PASS POS_CTRL_e8_at_40100a :: raw=e8f1600000 -> 0x407100
- PASS NEG_CTRL_6d024e_not_c3 :: byte=0x8b
- PASS R1_RET_ANCHOR :: start=0x6379b4 last=0x637a01 ret=retn
- PASS R1_END_IN_BODY :: end=0x637a01 in=True
- PASS R2_RET_ANCHOR :: start=0x637a02 last=0x637a9a ret=retn
- PASS R2_END_IN_BODY :: end=0x637a9a in=True
- PASS R1_GLOBAL_LOAD :: load=0x6379ec
- PASS R1_EDX_FROM_ECX :: va=0x6379f6
- PASS R1_INDIRECT_CALL :: va=0x6379ff
- PASS R1_NO_WRITEBACK :: wb=0
- PASS R2_GLOBAL_LOAD :: load=0x637a80
- PASS R2_EDX_FROM_ECX :: va=0x637a8a
- PASS R2_INDIRECT_CALL :: va=0x637a92
- PASS R2_NO_WRITEBACK :: wb=0
- PASS R1_EVENT_ID :: found=[('0x6379fa', '0x6379fa: 68c7110000           push     0x11c7')]
- PASS R2_EVENT_ID :: found=[('0x637a8d', '0x637a8d: 68c8110000           push     0x11c8')]
- PASS CALLEE_0x750920_PRESENT :: True
- PASS CALLEE_0x750920_RET_ANCHOR :: last=0x750931 ret=ret imm16=0x8
- PASS CALLEE_0x4c66c0_PRESENT :: True
- PASS CALLEE_0x4c66c0_RET_ANCHOR :: last=0x4c66fe ret=ret imm16=0x8
- PASS CALLEE_0x6521c0_PRESENT :: True
- PASS CALLEE_0x6521c0_RET_ANCHOR :: last=0x652227 ret=ret imm16=0x70
- PASS R1_CALL_0x750920_NO_GLOBAL_ECX_THIS :: call=0x750920 before_global_load=True ecx_src=0x6379dc: 8b88d4010000         mov      ecx, dword ptr [eax + 0x1d4]
- PASS R2_CALL_0x4c66c0_NO_GLOBAL_ECX_THIS :: call=0x4c66c0 before_global_load=True ecx_src=0x637a2c: 8d4c2414             lea      ecx, [esp + 0x14]
- PASS R2_CALL_0x6521c0_NO_GLOBAL_ECX_THIS :: call=0x6521c0 before_global_load=True ecx_src=0x637a38: b91b000000           mov      ecx, 0x1b
- PASS R2_CALL_0x750920_NO_GLOBAL_ECX_THIS :: call=0x750920 before_global_load=True ecx_src=0x637a6a: 8b88e0010000         mov      ecx, dword ptr [eax + 0x1e0]

## Verdict
- FINAL: H2
- reason: ecx from 0xac4b80 used only for mov edx,[ecx]; call dword ptr [edx] with 0x11c7/0x11c8; three callees receive stack/unrelated globals and occur before global load; zero write-back
- selection_cache_vs_event_flag: unresolved-static (binary alone cannot distinguish the semantic label of the published object)

## Final check line
- PASS ALL_CHECKS_PASS :: 29/29
