=== R296A 单次取证运行开始 ===
SHA256 exe = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
SHA256 tsv  = 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
SHA256 sym  = 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688
SHA16  exe/tsv/sym = 73201cc021497c95 3677ef4c1fca8792 4446f4f6917a33df
TSV lines(parsed) = 1392706
.text range = 0x401000..0x7e038d (size 0x3df38d)
symbols classes = 988

===== 1. 六个 Initializer 子类映射（按 vtable_va 升序） =====
VT 0x7eee80  CLASS ?$Initializer@VMPCooperative@@@MultiplayerGameMode
   slot0=0x5d8090 slot1=0x5d82b0 vfuncs=['0x5d8090', '0x5d82b0'] bases=['?$Initializer@VMPCooperative@@@MultiplayerGameMode', 'InitializerBase@MultiplayerGameMode']
VT 0x7eee8c  CLASS ?$Initializer@VFreeForAll@@@MultiplayerGameMode
   slot0=0x5d8070 slot1=0x5d8270 vfuncs=['0x5d8070', '0x5d8270'] bases=['?$Initializer@VFreeForAll@@@MultiplayerGameMode', 'InitializerBase@MultiplayerGameMode']
VT 0x7eee98  CLASS ?$Initializer@VUnholyAlliance@@@MultiplayerGameMode
   slot0=0x5d8050 slot1=0x5d8230 vfuncs=['0x5d8050', '0x5d8230'] bases=['?$Initializer@VUnholyAlliance@@@MultiplayerGameMode', 'InitializerBase@MultiplayerGameMode']
VT 0x7eeea4  CLASS ?$Initializer@VMultiplayerSiege@@@MultiplayerGameMode
   slot0=0x5d8030 slot1=0x5d81f0 vfuncs=['0x5d8030', '0x5d81f0'] bases=['?$Initializer@VMultiplayerSiege@@@MultiplayerGameMode', 'InitializerBase@MultiplayerGameMode']
VT 0x7eeeb0  CLASS ?$Initializer@VMultiplayerManBattle@@@MultiplayerGameMode
   slot0=0x5d8010 slot1=0x5d81b0 vfuncs=['0x5d8010', '0x5d81b0'] bases=['?$Initializer@VMultiplayerManBattle@@@MultiplayerGameMode', 'InitializerBase@MultiplayerGameMode']
VT 0x7eeebc  CLASS ?$Initializer@VMultiplayerBattle@@@MultiplayerGameMode
   slot0=0x5d7ff0 slot1=0x5d8170 vfuncs=['0x5d7ff0', '0x5d8170'] bases=['?$Initializer@VMultiplayerBattle@@@MultiplayerGameMode', 'InitializerBase@MultiplayerGameMode']
ASSERT PASS: 6 classes / 6 distinct slot1 / all slot1 inside .text
slot1 unique = 6 ; slot0 unique = 6

===== 2/3. 六个 slot1 函数体统计 + 字段写入集合 =====

--- slot1 0x5d82b0  ?$Initializer@VMPCooperative@@@MultiplayerGameMode ---
insn_count=22 entry_bytes=6844030000 entry_mn=push ret_addrs=['0x5d82e6', '0x5d82eb']
call_count=2 call_targets=['0x5c1470', '0x7c8e17']
jmp_count=0 jmp_targets=[]
write_count=0 unmatched_mov_mem_count=6
unmatched_mov_mem(first10)=[('0x5d82c1', '8b4c2418', 'ecx, dword ptr [esp + 0x18]'), ('0x5d82c5', '8b542414', 'edx, dword ptr [esp + 0x14]'), ('0x5d82ca', '8b4c2414', 'ecx, dword ptr [esp + 0x14]'), ('0x5d82cf', '8b542414', 'edx, dword ptr [esp + 0x14]'), ('0x5d82d4', '8b4c2414', 'ecx, dword ptr [esp + 0x14]'), ('0x5d82d9', '8b542414', 'edx, dword ptr [esp + 0x14]')]
BODY (all 22):
  0x5d82b0	6844030000	push	0x344
  0x5d82b5	e85d0b1f00	call	0x7c8e17
  0x5d82ba	83c404	add	esp, 4
  0x5d82bd	85c0	test	eax, eax
  0x5d82bf	7428	je	0x5d82e9
  0x5d82c1	8b4c2418	mov	ecx, dword ptr [esp + 0x18]
  0x5d82c5	8b542414	mov	edx, dword ptr [esp + 0x14]
  0x5d82c9	51	push	ecx
  0x5d82ca	8b4c2414	mov	ecx, dword ptr [esp + 0x14]
  0x5d82ce	52	push	edx
  0x5d82cf	8b542414	mov	edx, dword ptr [esp + 0x14]
  0x5d82d3	51	push	ecx
  0x5d82d4	8b4c2414	mov	ecx, dword ptr [esp + 0x14]
  0x5d82d8	52	push	edx
  0x5d82d9	8b542414	mov	edx, dword ptr [esp + 0x14]
  0x5d82dd	51	push	ecx
  0x5d82de	52	push	edx
  0x5d82df	8bc8	mov	ecx, eax
  0x5d82e1	e88a91feff	call	0x5c1470
  0x5d82e6	c21800	ret	0x18
  0x5d82e9	33c0	xor	eax, eax
  0x5d82eb	c21800	ret	0x18
WRITES (grouped):
  <none>
OFFSET SET = []
SIG SET = []

--- slot1 0x5d8270  ?$Initializer@VFreeForAll@@@MultiplayerGameMode ---
insn_count=22 entry_bytes=6a40 entry_mn=push ret_addrs=['0x5d82a3', '0x5d82a8']
call_count=2 call_targets=['0x5c5ce0', '0x7c8e17']
jmp_count=0 jmp_targets=[]
write_count=0 unmatched_mov_mem_count=6
unmatched_mov_mem(first10)=[('0x5d827e', '8b4c2418', 'ecx, dword ptr [esp + 0x18]'), ('0x5d8282', '8b542414', 'edx, dword ptr [esp + 0x14]'), ('0x5d8287', '8b4c2414', 'ecx, dword ptr [esp + 0x14]'), ('0x5d828c', '8b542414', 'edx, dword ptr [esp + 0x14]'), ('0x5d8291', '8b4c2414', 'ecx, dword ptr [esp + 0x14]'), ('0x5d8296', '8b542414', 'edx, dword ptr [esp + 0x14]')]
BODY (all 22):
  0x5d8270	6a40	push	0x40
  0x5d8272	e8a00b1f00	call	0x7c8e17
  0x5d8277	83c404	add	esp, 4
  0x5d827a	85c0	test	eax, eax
  0x5d827c	7428	je	0x5d82a6
  0x5d827e	8b4c2418	mov	ecx, dword ptr [esp + 0x18]
  0x5d8282	8b542414	mov	edx, dword ptr [esp + 0x14]
  0x5d8286	51	push	ecx
  0x5d8287	8b4c2414	mov	ecx, dword ptr [esp + 0x14]
  0x5d828b	52	push	edx
  0x5d828c	8b542414	mov	edx, dword ptr [esp + 0x14]
  0x5d8290	51	push	ecx
  0x5d8291	8b4c2414	mov	ecx, dword ptr [esp + 0x14]
  0x5d8295	52	push	edx
  0x5d8296	8b542414	mov	edx, dword ptr [esp + 0x14]
  0x5d829a	51	push	ecx
  0x5d829b	52	push	edx
  0x5d829c	8bc8	mov	ecx, eax
  0x5d829e	e83ddafeff	call	0x5c5ce0
  0x5d82a3	c21800	ret	0x18
  0x5d82a6	33c0	xor	eax, eax
  0x5d82a8	c21800	ret	0x18
WRITES (grouped):
  <none>
OFFSET SET = []
SIG SET = []

--- slot1 0x5d8230  ?$Initializer@VUnholyAlliance@@@MultiplayerGameMode ---
insn_count=22 entry_bytes=6a40 entry_mn=push ret_addrs=['0x5d8263', '0x5d8268']
call_count=2 call_targets=['0x5cb3a0', '0x7c8e17']
jmp_count=0 jmp_targets=[]
write_count=0 unmatched_mov_mem_count=6
unmatched_mov_mem(first10)=[('0x5d823e', '8b4c2418', 'ecx, dword ptr [esp + 0x18]'), ('0x5d8242', '8b542414', 'edx, dword ptr [esp + 0x14]'), ('0x5d8247', '8b4c2414', 'ecx, dword ptr [esp + 0x14]'), ('0x5d824c', '8b542414', 'edx, dword ptr [esp + 0x14]'), ('0x5d8251', '8b4c2414', 'ecx, dword ptr [esp + 0x14]'), ('0x5d8256', '8b542414', 'edx, dword ptr [esp + 0x14]')]
BODY (all 22):
  0x5d8230	6a40	push	0x40
  0x5d8232	e8e00b1f00	call	0x7c8e17
  0x5d8237	83c404	add	esp, 4
  0x5d823a	85c0	test	eax, eax
  0x5d823c	7428	je	0x5d8266
  0x5d823e	8b4c2418	mov	ecx, dword ptr [esp + 0x18]
  0x5d8242	8b542414	mov	edx, dword ptr [esp + 0x14]
  0x5d8246	51	push	ecx
  0x5d8247	8b4c2414	mov	ecx, dword ptr [esp + 0x14]
  0x5d824b	52	push	edx
  0x5d824c	8b542414	mov	edx, dword ptr [esp + 0x14]
  0x5d8250	51	push	ecx
  0x5d8251	8b4c2414	mov	ecx, dword ptr [esp + 0x14]
  0x5d8255	52	push	edx
  0x5d8256	8b542414	mov	edx, dword ptr [esp + 0x14]
  0x5d825a	51	push	ecx
  0x5d825b	52	push	edx
  0x5d825c	8bc8	mov	ecx, eax
  0x5d825e	e83d31ffff	call	0x5cb3a0
  0x5d8263	c21800	ret	0x18
  0x5d8266	33c0	xor	eax, eax
  0x5d8268	c21800	ret	0x18
WRITES (grouped):
  <none>
OFFSET SET = []
SIG SET = []

--- slot1 0x5d81f0  ?$Initializer@VMultiplayerSiege@@@MultiplayerGameMode ---
insn_count=22 entry_bytes=6a40 entry_mn=push ret_addrs=['0x5d8223', '0x5d8228']
call_count=2 call_targets=['0x5ca630', '0x7c8e17']
jmp_count=0 jmp_targets=[]
write_count=0 unmatched_mov_mem_count=6
unmatched_mov_mem(first10)=[('0x5d81fe', '8b4c2418', 'ecx, dword ptr [esp + 0x18]'), ('0x5d8202', '8b542414', 'edx, dword ptr [esp + 0x14]'), ('0x5d8207', '8b4c2414', 'ecx, dword ptr [esp + 0x14]'), ('0x5d820c', '8b542414', 'edx, dword ptr [esp + 0x14]'), ('0x5d8211', '8b4c2414', 'ecx, dword ptr [esp + 0x14]'), ('0x5d8216', '8b542414', 'edx, dword ptr [esp + 0x14]')]
BODY (all 22):
  0x5d81f0	6a40	push	0x40
  0x5d81f2	e8200c1f00	call	0x7c8e17
  0x5d81f7	83c404	add	esp, 4
  0x5d81fa	85c0	test	eax, eax
  0x5d81fc	7428	je	0x5d8226
  0x5d81fe	8b4c2418	mov	ecx, dword ptr [esp + 0x18]
  0x5d8202	8b542414	mov	edx, dword ptr [esp + 0x14]
  0x5d8206	51	push	ecx
  0x5d8207	8b4c2414	mov	ecx, dword ptr [esp + 0x14]
  0x5d820b	52	push	edx
  0x5d820c	8b542414	mov	edx, dword ptr [esp + 0x14]
  0x5d8210	51	push	ecx
  0x5d8211	8b4c2414	mov	ecx, dword ptr [esp + 0x14]
  0x5d8215	52	push	edx
  0x5d8216	8b542414	mov	edx, dword ptr [esp + 0x14]
  0x5d821a	51	push	ecx
  0x5d821b	52	push	edx
  0x5d821c	8bc8	mov	ecx, eax
  0x5d821e	e80d24ffff	call	0x5ca630
  0x5d8223	c21800	ret	0x18
  0x5d8226	33c0	xor	eax, eax
  0x5d8228	c21800	ret	0x18
WRITES (grouped):
  <none>
OFFSET SET = []
SIG SET = []

--- slot1 0x5d81b0  ?$Initializer@VMultiplayerManBattle@@@MultiplayerGameMode ---
insn_count=22 entry_bytes=6a40 entry_mn=push ret_addrs=['0x5d81e3', '0x5d81e8']
call_count=2 call_targets=['0x5c6150', '0x7c8e17']
jmp_count=0 jmp_targets=[]
write_count=0 unmatched_mov_mem_count=6
unmatched_mov_mem(first10)=[('0x5d81be', '8b4c2418', 'ecx, dword ptr [esp + 0x18]'), ('0x5d81c2', '8b542414', 'edx, dword ptr [esp + 0x14]'), ('0x5d81c7', '8b4c2414', 'ecx, dword ptr [esp + 0x14]'), ('0x5d81cc', '8b542414', 'edx, dword ptr [esp + 0x14]'), ('0x5d81d1', '8b4c2414', 'ecx, dword ptr [esp + 0x14]'), ('0x5d81d6', '8b542414', 'edx, dword ptr [esp + 0x14]')]
BODY (all 22):
  0x5d81b0	6a40	push	0x40
  0x5d81b2	e8600c1f00	call	0x7c8e17
  0x5d81b7	83c404	add	esp, 4
  0x5d81ba	85c0	test	eax, eax
  0x5d81bc	7428	je	0x5d81e6
  0x5d81be	8b4c2418	mov	ecx, dword ptr [esp + 0x18]
  0x5d81c2	8b542414	mov	edx, dword ptr [esp + 0x14]
  0x5d81c6	51	push	ecx
  0x5d81c7	8b4c2414	mov	ecx, dword ptr [esp + 0x14]
  0x5d81cb	52	push	edx
  0x5d81cc	8b542414	mov	edx, dword ptr [esp + 0x14]
  0x5d81d0	51	push	ecx
  0x5d81d1	8b4c2414	mov	ecx, dword ptr [esp + 0x14]
  0x5d81d5	52	push	edx
  0x5d81d6	8b542414	mov	edx, dword ptr [esp + 0x14]
  0x5d81da	51	push	ecx
  0x5d81db	52	push	edx
  0x5d81dc	8bc8	mov	ecx, eax
  0x5d81de	e86ddffeff	call	0x5c6150
  0x5d81e3	c21800	ret	0x18
  0x5d81e6	33c0	xor	eax, eax
  0x5d81e8	c21800	ret	0x18
WRITES (grouped):
  <none>
OFFSET SET = []
SIG SET = []

--- slot1 0x5d8170  ?$Initializer@VMultiplayerBattle@@@MultiplayerGameMode ---
insn_count=22 entry_bytes=6a40 entry_mn=push ret_addrs=['0x5d81a3', '0x5d81a8']
call_count=2 call_targets=['0x5c0dd0', '0x7c8e17']
jmp_count=0 jmp_targets=[]
write_count=0 unmatched_mov_mem_count=6
unmatched_mov_mem(first10)=[('0x5d817e', '8b4c2418', 'ecx, dword ptr [esp + 0x18]'), ('0x5d8182', '8b542414', 'edx, dword ptr [esp + 0x14]'), ('0x5d8187', '8b4c2414', 'ecx, dword ptr [esp + 0x14]'), ('0x5d818c', '8b542414', 'edx, dword ptr [esp + 0x14]'), ('0x5d8191', '8b4c2414', 'ecx, dword ptr [esp + 0x14]'), ('0x5d8196', '8b542414', 'edx, dword ptr [esp + 0x14]')]
BODY (all 22):
  0x5d8170	6a40	push	0x40
  0x5d8172	e8a00c1f00	call	0x7c8e17
  0x5d8177	83c404	add	esp, 4
  0x5d817a	85c0	test	eax, eax
  0x5d817c	7428	je	0x5d81a6
  0x5d817e	8b4c2418	mov	ecx, dword ptr [esp + 0x18]
  0x5d8182	8b542414	mov	edx, dword ptr [esp + 0x14]
  0x5d8186	51	push	ecx
  0x5d8187	8b4c2414	mov	ecx, dword ptr [esp + 0x14]
  0x5d818b	52	push	edx
  0x5d818c	8b542414	mov	edx, dword ptr [esp + 0x14]
  0x5d8190	51	push	ecx
  0x5d8191	8b4c2414	mov	ecx, dword ptr [esp + 0x14]
  0x5d8195	52	push	edx
  0x5d8196	8b542414	mov	edx, dword ptr [esp + 0x14]
  0x5d819a	51	push	ecx
  0x5d819b	52	push	edx
  0x5d819c	8bc8	mov	ecx, eax
  0x5d819e	e82d8cfeff	call	0x5c0dd0
  0x5d81a3	c21800	ret	0x18
  0x5d81a6	33c0	xor	eax, eax
  0x5d81a8	c21800	ret	0x18
WRITES (grouped):
  <none>
OFFSET SET = []
SIG SET = []

===== 4. H1/H2 裁决证据 =====
distinct_body_address_sets = 6 / 6
distinct_write_signatures = 1 / 6
distinct_offset_sets = 1 / 6
shared_unconditional_jmp_targets(cnt>=2) = []
cross_slot1_jmps = []
jmp_targets_outside_own_body = []
body_overlap_pairs(nonzero, top10) = []
vfuncs_slot1_second_unique = True
VERDICT = H2 (存在共享 tail-jmp 或写入集合完全相同)
EXCLUDED H1: shared_jmp=[] cross_slot=[] tail_out=[] distinct_sigs=1 distinct_offsets=1

===== 4b. 裁决澄清（机械规则与候选机制的区别，必读） =====
机械规则结论 H2 的唯一触发条件是：六个写入集合均为空集（distinct_sigs=1/distinct_offsets=1 的“全同”是空集空同），并非观测到“写入了相同字段”。
H2 所述机制（tail-jmp 到同一公共体）已被证伪：shared_jmp=[]、cross_slot=[]、jmp_targets_outside_own_body=[]，六个函数体地址集合两两零重叠。
六个 slot1 实为各自独立的工厂函数：地址互异、函数体各 22 条、分配调用同为 0x7c8e17 但分配尺寸 0x40×5 与 0x344×1（MPCooperative 特例），第二个 call 目标分别为 0x5c0dd0 / 0x5c6150 / 0x5ca630 / 0x5cb3a0 / 0x5c5ce0 / 0x5c1470，六个互异。
因此“字段写入差异”不在 slot1 本体，而在各自调用的专属构造函数 callee 内部；对“是否跳到同一共享实现”的回答是否，对“slot1 本体是否直接写字段”的回答也是否。
被排除解释 H1（“每个函数体都有对该子类私有字段的不同写入常量或偏移”）证据：六个本体 write_count 全为 0；被排除解释 H2 的跳板机制证据：无任何 jmp、零函数体重叠。

===== 5. 正控：两个非 Initializer 普通虚函数 =====
POS1 class=?$BlitPlainXlat@E vfunc[1]=0x4913f0 insn=24 ret=1 calls=0 writes=2 unmatched=7
     entry_bytes=56 first_write=0x49140a byte ptr [esp + 0x18], cl off=0x18
POS2 class=?$BlitPlainXlat@G vfunc[1]=0x4924c0 insn=24 ret=1 calls=0 writes=1 unmatched=8
     entry_bytes=56 first_write=0x4924da byte ptr [esp + 0x18], cl off=0x18
positive_control_attempts=14 positive_control_found=2

===== 5b. 负控：两个非函数地址 =====
NEG addr=0x4010b4 tsv_row=(4198580, 'c3', 'ret', '') insn_count=1 ret=['0x4010b4'] call_count=0 write_count=0 valid_function=False -> PASS
NEG addr=0x7eeebc tsv_row=NOT_IN_TSV insn_count=0 ret=[] call_count=0 write_count=0 valid_function=False -> PASS

===== 6. 输出文件 =====

elapsed_sec = 11.347
DONE
