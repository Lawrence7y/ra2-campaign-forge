R293CJ CARD B — SINGLE-RUN STATIC FORENSICS
binary=ra2bench/gamemd.exe sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 size=4825360
symbols=out/reverse/symbols.json sha256=4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688
image_base=0x400000 .text VA=0x401000 size=4060045 raw_off=0x1000; .rdata VA=0x7e1000
capstone=5.0.7 pefile=2024.8.26; detail=True only on 512-byte windows; full .text via disasm_lite/byte scan

=== B1: SLOT2 BODIES RAW BYTES + INSTRUCTION DIFF ===
A_base_0x5d8590 entry=0x5d8590 file_off=0x1d8590 window_bytes=512 first16=53 55 8b 6c 24 0c 56 85 ed 57 8b f1 0f 84 8c 00
  decoded 28 instructions, span 0x5d8590..0x5d85d5 (69 bytes), ret=0x5d85d2 opcode=c20800 text=ret 8
B_dyn_0x5d8730 entry=0x5d8730 file_off=0x1d8730 window_bytes=512 first16=53 55 8b 6c 24 0c 56 85 ed 57 8b f1 74 7c 8b 5c
  decoded 67 instructions, span 0x5d8730..0x5d87d7 (167 bytes), ret=0x5d87d4 opcode=c20800 text=ret 8
A_base_0x5d8590 normalized_stream:
  0x5d8590  53                       push ebx
  0x5d8591  55                       push ebp
  0x5d8592  8b6c240c                 mov ebp, dword ptr [esp + 0xc]
  0x5d8596  56                       push esi
  0x5d8597  85ed                     test ebp, ebp
  0x5d8599  57                       push edi
  0x5d859a  8bf1                     mov esi, ecx
  0x5d859c  0f848c000000             je L+158
  0x5d85a2  8b5c2418                 mov ebx, dword ptr [esp + 0x18]
  0x5d85a6  c6460c00                 mov byte ptr [esi + 0xc], 0
  0x5d85aa  85db                     test ebx, ebx
  0x5d85ac  7514                     jne L+50
  0x5d85ae  8d04ad00000000           lea eax, [ebp*4]
  0x5d85b5  50                       push eax
  0x5d85b6  e85c081f00               call 0x7c8e17
  0x5d85bb  83c404                   add esp, 4
  0x5d85be  8bf8                     mov edi, eax
  0x5d85c0  eb02                     jmp L+52
  0x5d85c2  8bfb                     mov edi, ebx
  0x5d85c4  85ff                     test edi, edi
  0x5d85c6  c6460c01                 mov byte ptr [esi + 0xc], 1
  0x5d85ca  7509                     jne L+69
  0x5d85cc  5f                       pop edi
  0x5d85cd  5e                       pop esi
  0x5d85ce  5d                       pop ebp
  0x5d85cf  32c0                     xor al, al
  0x5d85d1  5b                       pop ebx
  0x5d85d2  c20800                   ret 8
B_dyn_0x5d8730 normalized_stream:
  0x5d8730  53                       push ebx
  0x5d8731  55                       push ebp
  0x5d8732  8b6c240c                 mov ebp, dword ptr [esp + 0xc]
  0x5d8736  56                       push esi
  0x5d8737  85ed                     test ebp, ebp
  0x5d8739  57                       push edi
  0x5d873a  8bf1                     mov esi, ecx
  0x5d873c  747c                     je L+138
  0x5d873e  8b5c2418                 mov ebx, dword ptr [esp + 0x18]
  0x5d8742  c6460c00                 mov byte ptr [esi + 0xc], 0
  0x5d8746  85db                     test ebx, ebx
  0x5d8748  7514                     jne L+46
  0x5d874a  8d04ad00000000           lea eax, [ebp*4]
  0x5d8751  50                       push eax
  0x5d8752  e8c0061f00               call 0x7c8e17
  0x5d8757  83c404                   add esp, 4
  0x5d875a  8bf8                     mov edi, eax
  0x5d875c  eb02                     jmp L+48
  0x5d875e  8bfb                     mov edi, ebx
  0x5d8760  85ff                     test edi, edi
  0x5d8762  c6460c01                 mov byte ptr [esi + 0xc], 1
  0x5d8766  746f                     je L+167
  0x5d8768  8b4604                   mov eax, dword ptr [esi + 4]
  0x5d876b  85c0                     test eax, eax
  0x5d876d  7439                     je L+120
  0x5d876f  8b4e08                   mov ecx, dword ptr [esi + 8]
  0x5d8772  3be9                     cmp ebp, ecx
  0x5d8774  7d02                     jge L+72
  0x5d8776  8bcd                     mov ecx, ebp
  0x5d8778  33c0                     xor eax, eax
  0x5d877a  85c9                     test ecx, ecx
  0x5d877c  7e10                     jle L+94
  0x5d877e  8b5604                   mov edx, dword ptr [esi + 4]
  0x5d8781  40                       inc eax
  0x5d8782  3bc1                     cmp eax, ecx
  0x5d8784  8b5482fc                 mov edx, dword ptr [edx + eax*4 - 4]
  0x5d8788  895487fc                 mov dword ptr [edi + eax*4 - 4], edx
  0x5d878c  7cf0                     jl L+78
  0x5d878e  8a460d                   mov al, byte ptr [esi + 0xd]
  0x5d8791  84c0                     test al, al
  0x5d8793  7413                     je L+120
  0x5d8795  8b4604                   mov eax, dword ptr [esi + 4]
  0x5d8798  50                       push eax
  0x5d8799  e89f031f00               call 0x7c8b3d
  0x5d879e  83c404                   add esp, 4
  0x5d87a1  c7460400000000           mov dword ptr [esi + 4], 0
  0x5d87a8  33c0                     xor eax, eax
  0x5d87aa  897e04                   mov dword ptr [esi + 4], edi
  0x5d87ad  85db                     test ebx, ebx
  0x5d87af  0f94c0                   sete al
  0x5d87b2  896e08                   mov dword ptr [esi + 8], ebp
  0x5d87b5  88460d                   mov byte ptr [esi + 0xd], al
  0x5d87b8  eb07                     jmp L+145
  0x5d87ba  8b16                     mov edx, dword ptr [esi]
  0x5d87bc  8bce                     mov ecx, esi
  0x5d87be  ff520c                   call dword ptr [edx + 0xc]
  0x5d87c1  8b4608                   mov eax, dword ptr [esi + 8]
  0x5d87c4  8b4e10                   mov ecx, dword ptr [esi + 0x10]
  0x5d87c7  3bc1                     cmp eax, ecx
  0x5d87c9  7d03                     jge L+158
  0x5d87cb  894610                   mov dword ptr [esi + 0x10], eax
  0x5d87ce  5f                       pop edi
  0x5d87cf  5e                       pop esi
  0x5d87d0  5d                       pop ebp
  0x5d87d1  b001                     mov al, 1
  0x5d87d3  5b                       pop ebx
  0x5d87d4  c20800                   ret 8
raw_window_equal=False raw_first_difference={"addr_a": "0x5d859c", "addr_b": "0x5d873c", "byte_a": "0x0f", "byte_b": "0x74", "offset": 12}
normalized_instruction_count A=28 B=67 differing=49 bodies_equal=False
first_normalized_divergence={"a": "je L+158", "addr_a": "0x5d859c", "addr_b": "0x5d873c", "b": "je L+138", "index": 7}
  DIFF idx=7 A@0x5d859c=je L+158 B@0x5d873c=je L+138
  DIFF idx=11 A@0x5d85ac=jne L+50 B@0x5d8748=jne L+46
  DIFF idx=17 A@0x5d85c0=jmp L+52 B@0x5d875c=jmp L+48
  DIFF idx=21 A@0x5d85ca=jne L+69 B@0x5d8766=je L+167
  DIFF idx=22 A@0x5d85cc=pop edi B@0x5d8768=mov eax, dword ptr [esi + 4]
  DIFF idx=23 A@0x5d85cd=pop esi B@0x5d876b=test eax, eax
  DIFF idx=24 A@0x5d85ce=pop ebp B@0x5d876d=je L+120
  DIFF idx=25 A@0x5d85cf=xor al, al B@0x5d876f=mov ecx, dword ptr [esi + 8]
  DIFF idx=26 A@0x5d85d1=pop ebx B@0x5d8772=cmp ebp, ecx
  DIFF idx=27 A@0x5d85d2=ret 8 B@0x5d8774=jge L+72
  DIFF idx=28 A@n/a=<missing> B@0x5d8776=mov ecx, ebp
  DIFF idx=29 A@n/a=<missing> B@0x5d8778=xor eax, eax
  DIFF idx=30 A@n/a=<missing> B@0x5d877a=test ecx, ecx
  DIFF idx=31 A@n/a=<missing> B@0x5d877c=jle L+94
  DIFF idx=32 A@n/a=<missing> B@0x5d877e=mov edx, dword ptr [esi + 4]
  DIFF idx=33 A@n/a=<missing> B@0x5d8781=inc eax
  DIFF idx=34 A@n/a=<missing> B@0x5d8782=cmp eax, ecx
  DIFF idx=35 A@n/a=<missing> B@0x5d8784=mov edx, dword ptr [edx + eax*4 - 4]
  DIFF idx=36 A@n/a=<missing> B@0x5d8788=mov dword ptr [edi + eax*4 - 4], edx
  DIFF idx=37 A@n/a=<missing> B@0x5d878c=jl L+78
  DIFF idx=38 A@n/a=<missing> B@0x5d878e=mov al, byte ptr [esi + 0xd]
  DIFF idx=39 A@n/a=<missing> B@0x5d8791=test al, al
  DIFF idx=40 A@n/a=<missing> B@0x5d8793=je L+120
  DIFF idx=41 A@n/a=<missing> B@0x5d8795=mov eax, dword ptr [esi + 4]
  DIFF idx=42 A@n/a=<missing> B@0x5d8798=push eax
  DIFF idx=43 A@n/a=<missing> B@0x5d8799=call 0x7c8b3d
  DIFF idx=44 A@n/a=<missing> B@0x5d879e=add esp, 4
  DIFF idx=45 A@n/a=<missing> B@0x5d87a1=mov dword ptr [esi + 4], 0
  DIFF idx=46 A@n/a=<missing> B@0x5d87a8=xor eax, eax
  DIFF idx=47 A@n/a=<missing> B@0x5d87aa=mov dword ptr [esi + 4], edi
  DIFF idx=48 A@n/a=<missing> B@0x5d87ad=test ebx, ebx
  DIFF idx=49 A@n/a=<missing> B@0x5d87af=sete al
  ... 17 more diffs omitted in display (all counted)

=== B2: DIRECT E8 CALL TARGET SETS ===
A_base_0x5d8590 calls=1 targets=0x7c8e17
  CALL 0x5d85b6 E8 -> 0x7c8e17 bytes=e85c081f00
B_dyn_0x5d8730 calls=2 targets=0x7c8e17,0x7c8b3d
  CALL 0x5d8752 E8 -> 0x7c8e17 bytes=e8c0061f00
  CALL 0x5d8799 E8 -> 0x7c8b3d bytes=e89f031f00
call_target_sets_equal=False only_A=[] only_B=['0x7c8b3d']

=== B3: FIELD DISPLACEMENTS [esi+off] ===
  0x5d85a6 mov [esi+0xc] byte ptr [esi + 0xc], 0
  0x5d85c6 mov [esi+0xc] byte ptr [esi + 0xc], 1
A_base_0x5d8590 offsets_all=['0xc'] reads=[] writes=['0xc'] expected_present=['0xc']
  0x5d8742 mov [esi+0xc] byte ptr [esi + 0xc], 0
  0x5d8762 mov [esi+0xc] byte ptr [esi + 0xc], 1
  0x5d8768 mov [esi+0x4] eax, dword ptr [esi + 4]
  0x5d876f mov [esi+0x8] ecx, dword ptr [esi + 8]
  0x5d877e mov [esi+0x4] edx, dword ptr [esi + 4]
  0x5d878e mov [esi+0xd] al, byte ptr [esi + 0xd]
  0x5d8795 mov [esi+0x4] eax, dword ptr [esi + 4]
  0x5d87a1 mov [esi+0x4] dword ptr [esi + 4], 0
  0x5d87aa mov [esi+0x4] dword ptr [esi + 4], edi
  0x5d87b2 mov [esi+0x8] dword ptr [esi + 8], ebp
  0x5d87b5 mov [esi+0xd] byte ptr [esi + 0xd], al
  0x5d87ba mov [esi+0x0] edx, dword ptr [esi]
  0x5d87c1 mov [esi+0x8] eax, dword ptr [esi + 8]
  0x5d87c4 mov [esi+0x10] ecx, dword ptr [esi + 0x10]
  0x5d87cb mov [esi+0x10] dword ptr [esi + 0x10], eax
B_dyn_0x5d8730 offsets_all=['0x0', '0x10', '0x4', '0x8', '0xc', '0xd'] reads=['0x0', '0x10', '0x4', '0x8', '0xd'] writes=['0x10', '0x4', '0x8', '0xc', '0xd'] expected_present=['0x10', '0x4', '0x8', '0xc', '0xd']
field_offset_sets_equal=False expected_set=['0x10', '0x4', '0x8', '0xc', '0xd'] A_missing=['0x10', '0x4', '0x8', '0xd'] B_missing=[]

=== B4: STATIC WRITE SITES OF VPTRS TO GLOBALS ===
DIRECT_C705 0x5d5af1 dst=0xabfda0 imm=0x7eed20 bytes=c705a0fdab0020ed7e00
DIRECT_C705 0x5d5b28 dst=0xabfda0 imm=0x7eed40 bytes=c705a0fdab0040ed7e00
DIRECT_C705 0x5d5e45 dst=0xabfda0 imm=0x7eed20 bytes=c705a0fdab0020ed7e00
DIRECT_C705 0x5d5ea5 dst=0xabfda0 imm=0x7eed20 bytes=c705a0fdab0020ed7e00
DIRECT_C705 0x5d5f01 dst=0xabfda0 imm=0x7eed20 bytes=c705a0fdab0020ed7e00
DIRECT_C705 0x5d604d dst=0xabfda0 imm=0x7eed20 bytes=c705a0fdab0020ed7e00
DIRECT_C705 0x5d60a0 dst=0xabfda0 imm=0x7eed20 bytes=c705a0fdab0020ed7e00
DIRECT_C705 0x5d6181 dst=0xabfda0 imm=0x7eed20 bytes=c705a0fdab0020ed7e00
DIRECT_C705 0x5d61d4 dst=0xabfda0 imm=0x7eed20 bytes=c705a0fdab0020ed7e00
direct_c705_hits=9 fake_direct_hits=0
CHAIN_MOV 0x5d79f5 mov edi,0x7eed20 (bf20ed7e00892db4) -> within8 -> 0x5d7a05 mov dword ptr [0xabfda0],edi (893da0fdab00891d)
lite_instructions=1392592 chain_pair_hits=1 fake_chain_hits=0
all_write_site_addresses=0x5d5af1,0x5d5b28,0x5d5e45,0x5d5ea5,0x5d5f01,0x5d604d,0x5d60a0,0x5d6181,0x5d61d4,0x5d7a05

=== B5: CONTROLS ===
positive_control known_write=0x5D5AF1 bytes=c705a0fdab0020ed7e00 detected_by_B4=True
negative_control fake_global=0xabfdfc fake_vptr=0x7eee78 direct=0 chain=0
controls_pass=True

=== B6: SYMBOLS.JSON VTables AND RAW SLOT2 DWORD ===
vtable=0x7eed20 class=?$DynamicVectorClass@PAVMultiplayerGameMode@@ vfunc_count=7 slot2=0x5d8730 raw_rdata_[vt+8]=0x5d8730 match=True
vtable=0x7eed40 class=?$VectorClass@PAVMultiplayerGameMode@@ vfunc_count=7 slot2=0x5d8590 raw_rdata_[vt+8]=0x5d8590 match=True

=== B7: HASHES ===
sha256.gamemd=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
sha256.symbols=4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688

SUMMARY_JSON={"Q2": "slot2 bodies at 0x5d8590/0x5d8730 and vptr writes to 0xabfda0/0xabfda8", "bodies_equal": false, "controls_pass": true, "detail": {"call_sets_equal": false, "call_targets": [["0x7c8e17"], ["0x7c8b3d", "0x7c8e17"]], "chain_writes": [{"gap_instructions": 3, "load": "0x5d79f5", "load_bytes": "bf20ed7e00892db4", "load_op": "mov edi,0x7eed20", "store": "0x5d7a05", "store_bytes": "893da0fdab00891d", "store_op": "mov dword ptr [0xabfda0],edi"}], "direct_writes": [{"addr": "0x5d5af1", "bytes": "c705a0fdab0020ed7e00", "dst": "0xabfda0", "encoding": "c705", "imm": "0x7eed20"}, {"addr": "0x5d5b28", "bytes": "c705a0fdab0040ed7e00", "dst": "0xabfda0", "encoding": "c705", "imm": "0x7eed40"}, {"addr": "0x5d5e45", "bytes": "c705a0fdab0020ed7e00", "dst": "0xabfda0", "encoding": "c705", "imm": "0x7eed20"}, {"addr": "0x5d5ea5", "bytes": "c705a0fdab0020ed7e00", "dst": "0xabfda0", "encoding": "c705", "imm": "0x7eed20"}, {"addr": "0x5d5f01", "bytes": "c705a0fdab0020ed7e00", "dst": "0xabfda0", "encoding": "c705", "imm": "0x7eed20"}, {"addr": "0x5d604d", "bytes": "c705a0fdab0020ed7e00", "dst": "0xabfda0", "encoding": "c705", "imm": "0x7eed20"}, {"addr": "0x5d60a0", "bytes": "c705a0fdab0020ed7e00", "dst": "0xabfda0", "encoding": "c705", "imm": "0x7eed20"}, {"addr": "0x5d6181", "bytes": "c705a0fdab0020ed7e00", "dst": "0xabfda0", "encoding": "c705", "imm": "0x7eed20"}, {"addr": "0x5d61d4", "bytes": "c705a0fdab0020ed7e00", "dst": "0xabfda0", "encoding": "c705", "imm": "0x7eed20"}], "elapsed_sec": 12.914, "fake_chain_hits": 0, "fake_direct_hits": 0, "field_offsets": [["0xc"], ["0x0", "0x10", "0x4", "0x8", "0xc", "0xd"]], "normalized_diff_count": 49, "positive_control_detected": true, "raw_first_difference": {"addr_a": "0x5d859c", "addr_b": "0x5d873c", "byte_a": "0x0f", "byte_b": "0x74", "offset": 12}, "raw_window_equal": false, "ret_addresses": ["0x5d85d2", "0x5d87d4"], "ret_opcodes": ["c20800", "c20800"], "vtable_report": [{"match": true, "name": "?$DynamicVectorClass@PAVMultiplayerGameMode@@", "raw_dword": "0x5d8730", "slot2": "0x5d8730", "vtable": "0x7eed20"}, {"match": true, "name": "?$VectorClass@PAVMultiplayerGameMode@@", "raw_dword": "0x5d8590", "slot2": "0x5d8590", "vtable": "0x7eed40"}]}, "field_offsets_equal": false, "first_divergence": {"a": "je L+158", "addr_a": "0x5d859c", "addr_b": "0x5d873c", "b": "je L+138", "index": 7}, "sha256": {"gamemd": "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476", "symbols": "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688"}, "verdict": "H2", "write_sites": ["0x5d5af1", "0x5d5b28", "0x5d5e45", "0x5d5ea5", "0x5d5f01", "0x5d604d", "0x5d60a0", "0x5d6181", "0x5d61d4", "0x5d7a05"]}
