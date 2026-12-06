R297AG Card AUD - independent static audit evidence
scope: static only; no gamemd.exe launch; no CR/gate/four-piece files modified

=== provenance ===
binary=/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
tsv=/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv
binary_sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
tsv_sha256=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
image_base=0x400000
sections=.text@0x401000(raw=0x1000), .rdata@0x7e1000(raw=0x3e1000), .data@0x812000(raw=0x412000), .rsrc@0xb7a000(raw=0x47e000), .detour@0xb93000(raw=0x497000)
import_dlls=xyr.dll(1), KERNEL32.dll(162), USER32.dll(96), GDI32.dll(22), ADVAPI32.dll(9), SHELL32.dll(1), ole32.dll(15), OLEAUT32.dll(11), WINMM.dll(5), WSOCK32.dll(19), DDRAW.dll(1), DSOUND.dll(1), VERSION.dll(3), COMCTL32.dll(7), IMM32.dll(6), binkw32.dll(13)
timeGetTime_import=[('WINMM.dll', ('0x7e1530', 'timeGetTime'))]
0xac4b80_section=.data

=== TSV single-pass shape ===
tsv_lines=1392706 parsed_rows=1392706 bad_rows=0 duplicate_kept_rows=0
min_addr=0x401000 max_addr=0x7e038c unique_bytes=177386
e8e9_full_rel32_rows=71538 e8e9_operand_only_rows=7

=== controls ===
positive_control: va=0x40100a raw=e8f1600000 tsv=e8f1600000 bytes=e8f1600000 decoded=call 0x407100 target=0x407100 expected=0x407100 section=.text
negative_control: va=0x6d024e byte=0x8b expected_not=c3 section=.text

=== A3 decoded rel32 edges to audited targets ===
target=0x5be9b0 tsv_decoded_edges=1 raw_e8e9_opcode_hits=1
  tsv_edge={'addr': '0x5be0a8', 'opcode': '0xe8', 'bytes': 'e803090000', 'target': '0x5be9b0', 'pe_match': True, 'insn': 'call\t0x5be9b0'}
  raw_hit={'va': '0x5be0a8', 'opcode': '0xe8', 'bytes': 'e803090000'}
target=0x5be9a5 tsv_decoded_edges=0 raw_e8e9_opcode_hits=0
capstone_detail_window_at_0x5be0a8=[('0x5be0a8', 'e803090000', 'call', '0x5be9b0'), ('0x5be0ad', 'c7450064197e00', 'mov', 'dword ptr [ebp], 0x7e1964')]

=== A4 ret-bounded body of 0x6a4f20 ===
preceding_ret=0x6a4f10 tsv_bytes=c3 pe_bytes=c3
next_ret=0x6a4fed tsv_bytes=c20400 pe_bytes=c20400
pe_window=0x6a4f10..0x6a4ff1 length=225 tsv_rows=78 decoded=78 missing=[] extra=[]
  0x6a4f10 c3           ret
  0x6a4f11 90           nop
  0x6a4f12 90           nop
  0x6a4f13 90           nop
  0x6a4f14 90           nop
  0x6a4f15 90           nop
  0x6a4f16 90           nop
  0x6a4f17 90           nop
  0x6a4f18 90           nop
  0x6a4f19 90           nop
  0x6a4f1a 90           nop
  0x6a4f1b 90           nop
  0x6a4f1c 90           nop
  0x6a4f1d 90           nop
  0x6a4f1e 90           nop
  0x6a4f1f 90           nop
  0x6a4f20 8b442404     mov	eax, dword ptr [esp + 4]
  0x6a4f24 53           push	ebx
  0x6a4f25 55           push	ebp
  0x6a4f26 56           push	esi
  0x6a4f27 57           push	edi
  0x6a4f28 8bf9         mov	edi, ecx
  0x6a4f2a 50           push	eax
  0x6a4f2b e810790000   call	0x6ac840
  0x6a4f30 33db         xor	ebx, ebx
  0x6a4f32 8d8f24120000 lea	ecx, [edi + 0x1224]
  0x6a4f38 53           push	ebx
  0x6a4f39 53           push	ebx
  0x6a4f3a e831a7d8ff   call	0x42f670
  0x6a4f3f 53           push	ebx
  0x6a4f40 53           push	ebx
  0x6a4f41 8d8f5c120000 lea	ecx, [edi + 0x125c]
  0x6a4f47 e884790000   call	0x6ac8d0
  0x6a4f4c 8db778120000 lea	esi, [edi + 0x1278]
  0x6a4f52 bd16000000   mov	ebp, 0x16
  0x6a4f57 53           push	ebx
  0x6a4f58 53           push	ebx
  0x6a4f59 8bce         mov	ecx, esi
  0x6a4f5b e870790000   call	0x6ac8d0
  0x6a4f60 83c618       add	esi, 0x18
  0x6a4f63 4d           dec	ebp
  0x6a4f64 75f1         jne	0x6a4f57
  0x6a4f66 53           push	ebx
  0x6a4f67 8d8f00150000 lea	ecx, [edi + 0x1500]
  0x6a4f6d e88ecbe4ff   call	0x4f1b00
  0x6a4f72 8d8fc0140000 lea	ecx, [edi + 0x14c0]
  0x6a4f78 c70744037f00 mov	dword ptr [edi], 0x7f0344
  0x6a4f7e e85d0cd6ff   call	0x405be0
  0x6a4f83 8d8f24150000 lea	ecx, [edi + 0x1524]
  0x6a4f89 e8b23c0200   call	0x6c8c40
  0x6a4f8e 898720150000 mov	dword ptr [edi + 0x1520], eax
  0x6a4f94 899f28150000 mov	dword ptr [edi + 0x1528], ebx
  0x6a4f9a c70754ff7e00 mov	dword ptr [edi], 0x7eff54
  0x6a4fa0 8db744150000 lea	esi, [edi + 0x1544]
  0x6a4fa6 bd04000000   mov	ebp, 4
  0x6a4fab 891e         mov	dword ptr [esi], ebx
  0x6a4fad 885e04       mov	byte ptr [esi + 4], bl
  0x6a4fb0 8b0d84eda800 mov	ecx, dword ptr [0xa8ed84]
  0x6a4fb6 68c0c76a00   push	0x6ac7c0
  0x6a4fbb 6a4b         push	0x4b
  0x6a4fbd 8d5658       lea	edx, [esi + 0x58]
  0x6a4fc0 6a34         push	0x34
  0x6a4fc2 894e08       mov	dword ptr [esi + 8], ecx
  0x6a4fc5 895e10       mov	dword ptr [esi + 0x10], ebx
  0x6a4fc8 52           push	edx
  0x6a4fc9 895e14       mov	dword ptr [esi + 0x14], ebx
  0x6a4fcc c7461801000000 mov	dword ptr [esi + 0x18], 1
  0x6a4fd3 e81819d6ff   call	0x4068f0
  0x6a4fd8 81c6940f0000 add	esi, 0xf94
  0x6a4fde 4d           dec	ebp
  0x6a4fdf 75ca         jne	0x6a4fab
  0x6a4fe1 c70758307f00 mov	dword ptr [edi], 0x7f3058
  0x6a4fe7 8bc7         mov	eax, edi
  0x6a4fe9 5f           pop	edi
  0x6a4fea 5e           pop	esi
  0x6a4feb 5d           pop	ebp
  0x6a4fec 5b           pop	ebx
  0x6a4fed c20400       ret	4
direct_e8_calls=8 [('0x6a4f2b', 'e810790000', '0x6ac840'), ('0x6a4f3a', 'e831a7d8ff', '0x42f670'), ('0x6a4f47', 'e884790000', '0x6ac8d0'), ('0x6a4f5b', 'e870790000', '0x6ac8d0'), ('0x6a4f6d', 'e88ecbe4ff', '0x4f1b00'), ('0x6a4f7e', 'e85d0cd6ff', '0x405be0'), ('0x6a4f89', 'e8b23c0200', '0x6c8c40'), ('0x6a4fd3', 'e81819d6ff', '0x4068f0')]
ff15_import_calls=0 []
edi_from_incoming_ecx_at=0x6a4f28
derived_base_registers=['ecx', 'edi', 'edx', 'esi']
all_memory_writes=11
  write=('0x6a4f78', 'c70744037f00', 'mov', 'dword ptr [edi], 0x7f0344', 'edi')
  write=('0x6a4f8e', '898720150000', 'mov', 'dword ptr [edi + 0x1520], eax', 'edi')
  write=('0x6a4f94', '899f28150000', 'mov', 'dword ptr [edi + 0x1528], ebx', 'edi')
  write=('0x6a4f9a', 'c70754ff7e00', 'mov', 'dword ptr [edi], 0x7eff54', 'edi')
  write=('0x6a4fab', '891e', 'mov', 'dword ptr [esi], ebx', 'esi')
  write=('0x6a4fad', '885e04', 'mov', 'byte ptr [esi + 4], bl', 'esi')
  write=('0x6a4fc2', '894e08', 'mov', 'dword ptr [esi + 8], ecx', 'esi')
  write=('0x6a4fc5', '895e10', 'mov', 'dword ptr [esi + 0x10], ebx', 'esi')
  write=('0x6a4fc9', '895e14', 'mov', 'dword ptr [esi + 0x14], ebx', 'esi')
  write=('0x6a4fcc', 'c7461801000000', 'mov', 'dword ptr [esi + 0x18], 1', 'esi')
  write=('0x6a4fe1', 'c70758307f00', 'mov', 'dword ptr [edi], 0x7f3058', 'edi')
ecx_derived_memory_writes=11
return_edi_in_eax_at=0x6a4fe7

=== B1 reader bodies ===
R1 0x6379b4..0x637a01 rows=30 decoded=30 start_row=90 end_row=c3 end_pe=c3
  0x6379b4 90           nop
  0x6379b5 90           nop
  0x6379b6 90           nop
  0x6379b7 90           nop
  0x6379b8 90           nop
  0x6379b9 90           nop
  0x6379ba 90           nop
  0x6379bb 90           nop
  0x6379bc 90           nop
  0x6379bd 90           nop
  0x6379be 90           nop
  0x6379bf 90           nop
  0x6379c0 a0f44cac00   mov	al, byte ptr [0xac4cf4]
  0x6379c5 84c0         test	al, al
  0x6379c7 7538         jne	0x637a01
  0x6379c9 a1e0718800   mov	eax, dword ptr [0x8871e0]
  0x6379ce c605f44cac0001 mov	byte ptr [0xac4cf4], 1
  0x6379d5 6a00         push	0
  0x6379d7 ba00200000   mov	edx, 0x2000
  0x6379dc 8b88d4010000 mov	ecx, dword ptr [eax + 0x1d4]
  0x6379e2 680000803f   push	0x3f800000
  0x6379e7 e8348f1100   call	0x750920
  0x6379ec 8b0d804bac00 mov	ecx, dword ptr [0xac4b80]
  0x6379f2 85c9         test	ecx, ecx
  0x6379f4 740b         je	0x637a01
  0x6379f6 8b11         mov	edx, dword ptr [ecx]
  0x6379f8 6a00         push	0
  0x6379fa 68c7110000   push	0x11c7
  0x6379ff ff12         call	dword ptr [edx]
  0x637a01 c3           ret
R2 0x637a02..0x637a9a rows=58 decoded=58 start_row=90 end_row=c3 end_pe=c3
  0x637a02 90           nop
  0x637a03 90           nop
  0x637a04 90           nop
  0x637a05 90           nop
  0x637a06 90           nop
  0x637a07 90           nop
  0x637a08 90           nop
  0x637a09 90           nop
  0x637a0a 90           nop
  0x637a0b 90           nop
  0x637a0c 90           nop
  0x637a0d 90           nop
  0x637a0e 90           nop
  0x637a0f 90           nop
  0x637a10 a0f44cac00   mov	al, byte ptr [0xac4cf4]
  0x637a15 83ec70       sub	esp, 0x70
  0x637a18 53           push	ebx
  0x637a19 33db         xor	ebx, ebx
  0x637a1b 56           push	esi
  0x637a1c 3ac3         cmp	al, bl
  0x637a1e 57           push	edi
  0x637a1f 7473         je	0x637a94
  0x637a21 a14c3da800   mov	eax, dword ptr [0xa83d4c]
  0x637a26 6a2b         push	0x2b
  0x637a28 8b4830       mov	ecx, dword ptr [eax + 0x30]
  0x637a2b 51           push	ecx
  0x637a2c 8d4c2414     lea	ecx, [esp + 0x14]
  0x637a30 e88bece8ff   call	0x4c66c0
  0x637a35 83ec70       sub	esp, 0x70
  0x637a38 b91b000000   mov	ecx, 0x1b
  0x637a3d 8d74247c     lea	esi, [esp + 0x7c]
  0x637a41 8bfc         mov	edi, esp
  0x637a43 f3a5         rep movsd	dword ptr es:[edi], dword ptr [esi]
  0x637a45 66a5         movsw	word ptr es:[edi], word ptr [esi]
  0x637a47 a4           movsb	byte ptr es:[edi], byte ptr [esi]
  0x637a48 e873a70100   call	0x6521c0
  0x637a4d a1e0718800   mov	eax, dword ptr [0x8871e0]
  0x637a52 891dcc4cac00 mov	dword ptr [0xac4ccc], ebx
  0x637a58 891d384cac00 mov	dword ptr [0xac4c38], ebx
  0x637a5e 891df04bac00 mov	dword ptr [0xac4bf0], ebx
  0x637a64 881df44cac00 mov	byte ptr [0xac4cf4], bl
  0x637a6a 8b88e0010000 mov	ecx, dword ptr [eax + 0x1e0]
  0x637a70 53           push	ebx
  0x637a71 ba00200000   mov	edx, 0x2000
  0x637a76 680000803f   push	0x3f800000
  0x637a7b e8a08e1100   call	0x750920
  0x637a80 8b0d804bac00 mov	ecx, dword ptr [0xac4b80]
  0x637a86 3bcb         cmp	ecx, ebx
  0x637a88 740a         je	0x637a94
  0x637a8a 8b11         mov	edx, dword ptr [ecx]
  0x637a8c 53           push	ebx
  0x637a8d 68c8110000   push	0x11c8
  0x637a92 ff12         call	dword ptr [edx]
  0x637a94 5f           pop	edi
  0x637a95 5e           pop	esi
  0x637a96 5b           pop	ebx
  0x637a97 83c470       add	esp, 0x70
  0x637a9a c3           ret

=== B2/B3 reader dataflow ===
R1 global_load=0x6379ec post_load_ecx_reads=[('0x6379f2', 'test', 'ecx, ecx'), ('0x6379f6', 'mov', 'edx, dword ptr [ecx]')]
R1 edx_from_ecx=[('0x6379f6', 'mov', 'edx, dword ptr [ecx]')] indirect_call_edx=[('0x6379ff', 'call', 'dword ptr [edx]')] event_constants=[('0x6379fa', '0x11c7', '68c7110000')] writeback_to_ac4b80=[]
R1 three_callee_calls(addr,target,before_global_load)=[('0x6379e7', '0x750920', True)]
R2 global_load=0x637a80 post_load_ecx_reads=[('0x637a86', 'cmp', 'ecx, ebx'), ('0x637a8a', 'mov', 'edx, dword ptr [ecx]')]
R2 edx_from_ecx=[('0x637a8a', 'mov', 'edx, dword ptr [ecx]')] indirect_call_edx=[('0x637a92', 'call', 'dword ptr [edx]')] event_constants=[('0x637a8d', '0x11c8', '68c8110000')] writeback_to_ac4b80=[]
R2 three_callee_calls(addr,target,before_global_load)=[('0x637a30', '0x4c66c0', True), ('0x637a48', '0x6521c0', True), ('0x637a7b', '0x750920', True)]

=== B3 callee bodies ===
callee=0x750920 last_row=0x750931 rows=8 decoded=9 writeback_to_ac4b80=[] ff15=[]
  0x750920 51           push	ecx
  0x750921 a0ac648400   mov	al, byte ptr [0x8464ac]
  0x750926 89542400     mov	dword ptr [esp], edx
  0x75092a 84c0         test	al, al
  0x75092c 7506         jne	0x750934
  0x75092e 33c0         xor	eax, eax
  0x750930 59           pop	ecx
  0x750931 c20800       ret	8
callee=0x4c66c0 last_row=0x4c66fe rows=22 decoded=22 writeback_to_ac4b80=[] ff15=[]
  0x4c66c0 53           push	ebx
  0x4c66c1 8b5c240c     mov	ebx, dword ptr [esp + 0xc]
  0x4c66c5 8bc3         mov	eax, ebx
  0x4c66c7 56           push	esi
  0x4c66c8 25ff000000   and	eax, 0xff
  0x4c66cd 8bf1         mov	esi, ecx
  0x4c66cf 8b0c851c098200 mov	ecx, dword ptr [eax*4 + 0x82091c]
  0x4c66d6 51           push	ecx
  0x4c66d7 68f00b8200   push	0x820bf0
  0x4c66dc e8ff01f4ff   call	0x4068e0
  0x4c66e1 8b442414     mov	eax, dword ptr [esp + 0x14]
  0x4c66e5 83c408       add	esp, 8
  0x4c66e8 85c0         test	eax, eax
  0x4c66ea 7c15         jl	0x4c6701
  0x4c66ec 884602       mov	byte ptr [esi + 2], al
  0x4c66ef 881e         mov	byte ptr [esi], bl
  0x4c66f1 8b1584eda800 mov	edx, dword ptr [0xa8ed84]
  0x4c66f7 8bc6         mov	eax, esi
  0x4c66f9 895603       mov	dword ptr [esi + 3], edx
  0x4c66fc 5e           pop	esi
  0x4c66fd 5b           pop	ebx
  0x4c66fe c20800       ret	8
callee=0x6521c0 last_row=0x652227 rows=30 decoded=30 writeback_to_ac4b80=[] ff15=[('0x6521f7', 'ff1530157e00')]
  0x6521c0 a184eda800   mov	eax, dword ptr [0xa8ed84]
  0x6521c5 89442407     mov	dword ptr [esp + 7], eax
  0x6521c9 a1c802a800   mov	eax, dword ptr [0xa802c8]
  0x6521ce 3d80000000   cmp	eax, 0x80
  0x6521d3 7d55         jge	0x65222a
  0x6521d5 a1d002a800   mov	eax, dword ptr [0xa802d0]
  0x6521da 56           push	esi
  0x6521db 57           push	edi
  0x6521dc 8d74240c     lea	esi, [esp + 0xc]
  0x6521e0 8d0cc0       lea	ecx, [eax + eax*8]
  0x6521e3 8d0488       lea	eax, [eax + ecx*4]
  0x6521e6 b91b000000   mov	ecx, 0x1b
  0x6521eb 8dbc40d402a800 lea	edi, [eax + eax*2 + 0xa802d4]
  0x6521f2 f3a5         rep movsd	dword ptr es:[edi], dword ptr [esi]
  0x6521f4 66a5         movsw	word ptr es:[edi], word ptr [esi]
  0x6521f6 a4           movsb	byte ptr es:[edi], byte ptr [esi]
  0x6521f7 ff1530157e00 call	dword ptr [0x7e1530]
  0x6521fd 8b15d002a800 mov	edx, dword ptr [0xa802d0]
  0x652203 5f           pop	edi
  0x652204 5e           pop	esi
  0x652205 890495543aa800 mov	dword ptr [edx*4 + 0xa83a54], eax
  0x65220c a1d002a800   mov	eax, dword ptr [0xa802d0]
  0x652211 40           inc	eax
  0x652212 83e07f       and	eax, 0x7f
  0x652215 a3d002a800   mov	dword ptr [0xa802d0], eax
  0x65221a a1c802a800   mov	eax, dword ptr [0xa802c8]
  0x65221f 40           inc	eax
  0x652220 a3c802a800   mov	dword ptr [0xa802c8], eax
  0x652225 b001         mov	al, 1
  0x652227 c27000       ret	0x70

=== per-claim verdicts ===
A1 PASS | observed_sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
A2 PASS | observed_sha256=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e lines=1392706 bad_rows=0
A3 PASS | exact_decoded_edges_to_0x5be9b0=[{'addr': '0x5be0a8', 'opcode': '0xe8', 'bytes': 'e803090000', 'target': '0x5be9b0', 'pe_match': True, 'insn': 'call\t0x5be9b0'}] exact_decoded_edges_to_0x5be9a5=0 raw_e8_hits_b0=1 raw_hits_a5=0
A4 PASS | anchors=0x6a4f10/0x6a4fed rows=78 decoded=78 e8=8 ff15=0 edi_src=0x6a4f28 ecx_writes=11 all_writes=11 eax_from_edi=0x6a4fe7
B1 PASS | R1=0x6379b4..0x637a01 rows=30 decoded=30 end_byte=c3 R2=0x637a02..0x637a9a rows=58 decoded=58 end_byte=c3
B2 PASS | global_loads=0x6379ec/0x637a80 post_load_ecx_reads=[('0x6379f2', 'test', 'ecx, ecx'), ('0x6379f6', 'mov', 'edx, dword ptr [ecx]')]/[('0x637a86', 'cmp', 'ecx, ebx'), ('0x637a8a', 'mov', 'edx, dword ptr [ecx]')] edx_from_ecx=[('0x6379f6', 'mov', 'edx, dword ptr [ecx]')]/[('0x637a8a', 'mov', 'edx, dword ptr [ecx]')] call_edx=[('0x6379ff', 'call', 'dword ptr [edx]')]/[('0x637a92', 'call', 'dword ptr [edx]')] events=[('0x6379fa', '0x11c7', '68c7110000')]/[('0x637a8d', '0x11c8', '68c8110000')]
B3 PASS | R1_calls=[('0x6379e7', '0x750920', True)] R2_calls=[('0x637a30', '0x4c66c0', True), ('0x637a48', '0x6521c0', True), ('0x637a7b', '0x750920', True)] reader_writeback=[]/[] callee_writebacks={'0x750920': [], '0x4c66c0': [], '0x6521c0': []}
B4 PASS | static-evidence-only: interface call via [edx] plus event ids 0x11c7/0x11c8; no decoded instruction, TSV operand, section name or import names the object as selection-cache or event-flag; semantic label remains unresolved by static evidence

overall_verdict=PASS

=== executor-report cross-check ===
cardA_executor: binary_sha256 and tsv_sha256 and rows=1392706 and bad_rows=0 agree with raw recomputation
cardA_discrepancy: executor check named no-exact-decoded-rel32-edges is marked FAIL because it expected zero decoded edges to the target set; raw recomputation for audited claim A3 observes exactly one exact decoded E8 edge to 0x5be9b0 at 0x5be0a8 with bytes e803090000 and zero to 0x5be9a5. The audit sides with raw bytes: A3 PASS. Executor FINAL H2 concerns allocator/fresh-pointer and H1 conjunction, which is outside the four A claims; raw A4 subclaims all match the executor listing and pass.
cardB_executor: all 29 checks and FINAL H2 agree with raw recomputation; selection_cache_vs_event_flag=unresolved-static matches B4; no discrepancy found
method_note: pefile used for section mapping and imports; capstone detail=True used only on small windows at 0x40100a, 0x5be0a8, 0x6a4f10..0x6a4ff0, 0x6379b4..0x637a9b and three bounded callees; whole .text was never disassembled with detail=True
