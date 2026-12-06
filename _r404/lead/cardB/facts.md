# R404 Card B · 0x408560 尺寸计算语义与 WAVEFORMATEX → [edx+0x284] 数据流

生成时间：2026-12-06T04:16:18.992073+00:00  
样本：`/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe`  
SHA256：`73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`，大小：4825360 字节  
工具：capstone 5.0.7，pefile 2024.8.26

## 裁决

**H1** —— 0x408560 does not read WAVEFORMATEX core fields directly; it reads the cached dword at [ecx+0x14] (format+0x2c, where R401 saw the WAVEFORMATEX pointer stored) as the divisor operand. The 0x7208ce -> 0x7208dc -> fild/fstp -> [edx+0x284] path is closed, so H1 holds for the size calculation/dataflow chain; H2 is excluded, but 'nChannels/wBitsPerSample directly drive the result' remains unproven.

机器判定标志：{"div_call_present_at_0x7208dc": true, "fild_fstp_overlaps_edx_284_write": true, "function_reads_wave_core_fields": false, "function_reads_wavepointer_slot_from_format": true, "function_return_semantics": "If [ecx+0x14]!=0: eax:edx = signed64([edx]) * 1000 / signed64([ecx+0x14]); if [ecx+0x14]==0 returns 0. The value read at [ecx+0x14] is a WAVEFORMATEX-related pointer/field cached at format+0x2c, not nChannels/wBitsPerSample/any WAVEFORMATEX field; the numeric value of that cached pointer/field is the divisor. Static evidence alone does not prove it is the allocated WAVEFORMATEX pointer.", "size_call_present_at_0x7208ce": true, "wave_core_field_offsets_read": [], "write_to_edx_plus_0x284_found": true}

## 关键证据（地址 + hex）

1. wave_pointer_slot_read @ 0x408561；hex=8b 71 14；asm=mov esi, dword ptr [ecx + 0x14]
2. mul_helper_call @ 0x408575；hex=e8 46 09 3c 00；asm=call 0x7c8ec0；target=0x7c8ec0
3. div_helper_call_in_func @ 0x408585；hex=e8 f6 0d 3c 00；asm=call 0x7c9380；target=0x7c9380
4. call @ 0x7208dc；hex=e8 9f 8a 0a 00；target=0x7c9380
5. target_reload @ 0x7208c1；hex=8b 6f 18；asm=mov ebp, dword ptr [edi + 0x18]
6. numerator_load @ 0x7208c4；hex=8b 54 24 10；asm=mov edx, dword ptr [esp + 0x10]
7. format_struct_load @ 0x7208c8；hex=8d 4c 24 18；asm=lea ecx, [esp + 0x18]
8. target_adjust @ 0x7208cc；hex=03 ee；asm=add ebp, esi
9. edx_reload @ 0x7208e1；hex=8b 55 00；asm=mov edx, dword ptr [ebp]
10. size_call_0x408560 @ 0x7208ce；hex=e8 8d 7c ce ff；asm=call 0x408560
11. div_arg_0 @ 0x7208d3；hex=6a 00；asm=push 0
12. div_arg_1000 @ 0x7208d5；hex=68 e8 03 00 00；asm=push 0x3e8
13. div_arg_edx @ 0x7208da；hex=52；asm=push edx
14. div_arg_eax @ 0x7208db；hex=50；asm=push eax
15. division_result_store @ 0x7208e4；hex=89 44 24 14；asm=mov dword ptr [esp + 0x14], eax
16. fp_instruction @ 0x7208e8；hex=db 44 24 14；asm=fild dword ptr [esp + 0x14]
17. fp_instruction @ 0x7208ec；hex=d9 9a 84 02 00 00；asm=fstp dword ptr [edx + 0x284]

## 0x408560 函数语义（detail 反汇编，覆盖两条返回路径）

- 入口 0x408560，ret 指令：[{"addr": "0x40858c", "bytes": "c3", "asm": "ret"}, {"addr": "0x408592", "bytes": "c3", "asm": "ret"}]
- detail 指令数：28；字节长度：51；函数字节 SHA256：`36b21429f08a94c90f371f72e28d56de6f3d119be60ca3a7a5bdd805af84b9df`
- 段映射：{"file_offset": "0x8560", "in_section": true, "pointer_to_raw_data": "0x1000", "raw_size": "0x3e0000", "rva": "0x8560", "section": ".text", "virtual_address": "0x1000", "virtual_size": "0x3df38d"}
- 输入寄存器：{"ecx": "format-info struct pointer; [ecx+0x14] read by 0x408561; at 0x7208ce ecx=&format[0x18], so [ecx+0x14]=format+0x2c", "edx": "duration/numerator passed from 0x7208c4 mov edx,[esp+0x10]; copied to eax at 0x408566"}
- 返回值语义：If [ecx+0x14]!=0: eax:edx = signed64([edx]) * 1000 / signed64([ecx+0x14]); if [ecx+0x14]==0 returns 0. The value read at [ecx+0x14] is a WAVEFORMATEX-related pointer/field cached at format+0x2c, not nChannels/wBitsPerSample/any WAVEFORMATEX field; the numeric value of that cached pointer/field is the divisor. Static evidence alone does not prove it is the allocated WAVEFORMATEX pointer.
- 裁决说明：0x408560 does not read WAVEFORMATEX core fields directly; it reads the cached dword at [ecx+0x14] (format+0x2c, where R401 saw the WAVEFORMATEX pointer stored) as the divisor operand. The 0x7208ce -> 0x7208dc -> fild/fstp -> [edx+0x284] path is closed, so H1 holds for the size calculation/dataflow chain; H2 is excluded, but 'nChannels/wBitsPerSample directly drive the result' remains unproven.
- 关键证据共 17 条，其中核心链 5 条：0x408561 / 0x7208ce / 0x7208dc / 0x7208e4 / 0x7208ec。
- 读取的 WAVEFORMATEX 候选字段偏移：[]
- 非栈基址的字段读取明细：[]
- 栈槽访问：[]
- EAX 写入轨迹：[{"addr": "0x40856d", "asm": "cdq", "bytes": "99"}, {"addr": "0x408580", "asm": "cdq", "bytes": "99"}]
- EAX 读取（来自操作数模型）：[{"addr": "0x408574", "asm": "push eax"}, {"addr": "0x40857a", "asm": "mov ecx, eax"}, {"addr": "0x408582", "asm": "push eax"}, {"addr": "0x40858d", "asm": "xor eax, eax"}, {"addr": "0x40858d", "asm": "xor eax, eax"}]
- 最终 EAX 来源：{"addr": "0x408580", "asm": "cdq", "bytes": "99"}

完整逐条反汇编（地址 | hex | asm | regs_read | regs_write）：

| addr | hex | asm | reads | writes |
|---|---|---|---|---|
| 0x408560 | 56 | push esi | esp | esp |
| 0x408561 | 8b 71 14 | mov esi, dword ptr [ecx + 0x14] |  |  |
| 0x408564 | 85 f6 | test esi, esi |  | eflags |
| 0x408566 | 8b c2 | mov eax, edx |  |  |
| 0x408568 | 74 23 | je 0x40858d | eflags |  |
| 0x40856a | 57 | push edi | esp | esp |
| 0x40856b | 6a 00 | push 0 | esp | esp |
| 0x40856d | 99 | cdq | eax | eax,edx |
| 0x40856e | 68 e8 03 00 00 | push 0x3e8 | esp | esp |
| 0x408573 | 52 | push edx | esp | esp |
| 0x408574 | 50 | push eax | esp | esp |
| 0x408575 | e8 46 09 3c 00 | call 0x7c8ec0 | esp,eip | esp |
| 0x40857a | 8b c8 | mov ecx, eax |  |  |
| 0x40857c | 8b c6 | mov eax, esi |  |  |
| 0x40857e | 8b fa | mov edi, edx |  |  |
| 0x408580 | 99 | cdq | eax | eax,edx |
| 0x408581 | 52 | push edx | esp | esp |
| 0x408582 | 50 | push eax | esp | esp |
| 0x408583 | 57 | push edi | esp | esp |
| 0x408584 | 51 | push ecx | esp | esp |
| 0x408585 | e8 f6 0d 3c 00 | call 0x7c9380 | esp,eip | esp |
| 0x40858a | 5f | pop edi | esp | esp |
| 0x40858b | 5e | pop esi | esp | esp |
| 0x40858c | c3 | ret | esp | esp |
| 0x40858d | 33 c0 | xor eax, eax |  | eflags |
| 0x40858f | 33 d2 | xor edx, edx |  | eflags |
| 0x408591 | 5e | pop esi | esp | esp |
| 0x408592 | c3 | ret | esp | esp |

## 调用点 0x7208b8–0x7208dc+（detail 反汇编）

- 段映射：{"file_offset": "0x3208b8", "in_section": true, "pointer_to_raw_data": "0x1000", "raw_size": "0x3e0000", "rva": "0x3208b8", "section": ".text", "virtual_address": "0x1000", "virtual_size": "0x3df38d"}
- detail 指令数：124
- 调用序列：[{"addr": "0x7208b8", "asm": "call 0x408610", "bytes": "e8 53 7d ce ff", "target": "0x408610"}, {"addr": "0x7208ce", "asm": "call 0x408560", "bytes": "e8 8d 7c ce ff", "target": "0x408560"}, {"addr": "0x7208dc", "asm": "call 0x7c9380", "bytes": "e8 9f 8a 0a 00", "target": "0x7c9380"}, {"addr": "0x72090c", "asm": "call 0x43ae50", "bytes": "e8 3f a5 d1 ff", "target": "0x43ae50"}, {"addr": "0x72091d", "asm": "call 0x431b80", "bytes": "e8 5e 12 d1 ff", "target": "0x431b80"}, {"addr": "0x7209d3", "asm": "call 0x407000", "bytes": "e8 28 66 ce ff", "target": "0x407000"}, {"addr": "0x720a0f", "asm": "call 0x4080d0", "bytes": "e8 bc 76 ce ff", "target": "0x4080d0"}]
- 0x7208ce call 0x408560：True
- 0x7208dc call 0x7c9380：True
- 0x7208ce 前寄存器写入：[]
- 两 call 之间指令：[{"addr": "0x7208d3", "asm": "push 0", "bytes": "6a 00", "groups": ["not64bitmode"], "mnemonic": "push", "op_str": "0", "operands": [{"access": 0, "imm": "0x0", "imm_i": 0, "size": 4, "type": "imm"}], "regs_read": ["esp"], "regs_write": ["esp"], "size": 2}, {"addr": "0x7208d5", "asm": "push 0x3e8", "bytes": "68 e8 03 00 00", "groups": ["not64bitmode"], "mnemonic": "push", "op_str": "0x3e8", "operands": [{"access": 0, "imm": "0x3e8", "imm_i": 1000, "size": 4, "type": "imm"}], "regs_read": ["esp"], "regs_write": ["esp"], "size": 5}, {"addr": "0x7208da", "asm": "push edx", "bytes": "52", "groups": ["not64bitmode"], "mnemonic": "push", "op_str": "edx", "operands": [{"access": 1, "reg": "edx", "size": 4, "type": "reg"}], "regs_read": ["esp"], "regs_write": ["esp"], "size": 1}, {"addr": "0x7208db", "asm": "push eax", "bytes": "50", "groups": ["not64bitmode"], "mnemonic": "push", "op_str": "eax", "operands": [{"access": 1, "reg": "eax", "size": 4, "type": "reg"}], "regs_read": ["esp"], "regs_write": ["esp"], "size": 1}]
- EAX/EDX/ECX 读写时间线：[]
- 满足 base=edx, disp=+0x284 的内存操作数（Capstone 5.0.7 将 fstp 目标记为 READ，不进入 mem_access(write=True) 过滤）：[]
- fild/fst* 指令：[{"addr": "0x7208e8", "asm": "fild dword ptr [esp + 0x14]", "bytes": "db 44 24 14"}, {"addr": "0x7208ec", "asm": "fstp dword ptr [edx + 0x284]", "bytes": "d9 9a 84 02 00 00"}]

完整逐条反汇编：

| addr | hex | asm | reads | writes |
|---|---|---|---|---|
| 0x7208b8 | e8 53 7d ce ff | call 0x408610 | esp,eip | esp |
| 0x7208bd | 85 c0 | test eax, eax |  | eflags |
| 0x7208bf | 74 31 | je 0x7208f2 | eflags |  |
| 0x7208c1 | 8b 6f 18 | mov ebp, dword ptr [edi + 0x18] |  |  |
| 0x7208c4 | 8b 54 24 10 | mov edx, dword ptr [esp + 0x10] |  |  |
| 0x7208c8 | 8d 4c 24 18 | lea ecx, [esp + 0x18] |  |  |
| 0x7208cc | 03 ee | add ebp, esi |  | eflags |
| 0x7208ce | e8 8d 7c ce ff | call 0x408560 | esp,eip | esp |
| 0x7208d3 | 6a 00 | push 0 | esp | esp |
| 0x7208d5 | 68 e8 03 00 00 | push 0x3e8 | esp | esp |
| 0x7208da | 52 | push edx | esp | esp |
| 0x7208db | 50 | push eax | esp | esp |
| 0x7208dc | e8 9f 8a 0a 00 | call 0x7c9380 | esp,eip | esp |
| 0x7208e1 | 8b 55 00 | mov edx, dword ptr [ebp] |  |  |
| 0x7208e4 | 89 44 24 14 | mov dword ptr [esp + 0x14], eax |  |  |
| 0x7208e8 | db 44 24 14 | fild dword ptr [esp + 0x14] |  | fpsw |
| 0x7208ec | d9 9a 84 02 00 00 | fstp dword ptr [edx + 0x284] |  | fpsw |
| 0x7208f2 | 8d 8c 24 90 00 00 00 | lea ecx, [esp + 0x90] |  |  |
| 0x7208f9 | c7 44 24 38 b0 16 7e 00 | mov dword ptr [esp + 0x38], 0x7e16b0 |  |  |
| 0x720901 | c7 84 24 9c 00 00 00 00 00 00 00 | mov dword ptr [esp + 0x9c], 0 |  |  |
| 0x72090c | e8 3f a5 d1 ff | call 0x43ae50 | esp,eip | esp |
| 0x720911 | 8d 4c 24 38 | lea ecx, [esp + 0x38] |  |  |
| 0x720915 | c7 44 24 38 68 16 7e 00 | mov dword ptr [esp + 0x38], 0x7e1668 |  |  |
| 0x72091d | e8 5e 12 d1 ff | call 0x431b80 | esp,eip | esp |
| 0x720922 | 8b 47 24 | mov eax, dword ptr [edi + 0x24] |  |  |
| 0x720925 | 43 | inc ebx |  | eflags |
| 0x720926 | 3b d8 | cmp ebx, eax |  | eflags |
| 0x720928 | 0f 8c 02 ff ff ff | jl 0x720830 | eflags |  |
| 0x72092e | 5e | pop esi | esp | esp |
| 0x72092f | 5d | pop ebp | esp | esp |
| 0x720930 | 5f | pop edi | esp | esp |
| 0x720931 | 5b | pop ebx | esp | esp |
| 0x720932 | 81 c4 94 02 00 00 | add esp, 0x294 |  | eflags |
| 0x720938 | c3 | ret | esp | esp |
| 0x720939 | 90 | nop |  |  |
| 0x72093a | 90 | nop |  |  |
| 0x72093b | 90 | nop |  |  |
| 0x72093c | 90 | nop |  |  |
| 0x72093d | 90 | nop |  |  |
| 0x72093e | 90 | nop |  |  |
| 0x72093f | 90 | nop |  |  |
| 0x720940 | 8b 44 24 04 | mov eax, dword ptr [esp + 4] |  |  |
| 0x720944 | 8b 51 24 | mov edx, dword ptr [ecx + 0x24] |  |  |
| 0x720947 | 3b c2 | cmp eax, edx |  | eflags |
| 0x720949 | 73 09 | jae 0x720954 | eflags |  |
| 0x72094b | 8b 49 18 | mov ecx, dword ptr [ecx + 0x18] |  |  |
| 0x72094e | 8b 04 81 | mov eax, dword ptr [ecx + eax*4] |  |  |
| 0x720951 | c2 04 00 | ret 4 | esp | esp |
| 0x720954 | b8 70 47 84 00 | mov eax, 0x844770 |  |  |
| 0x720959 | c2 04 00 | ret 4 | esp | esp |
| 0x72095c | 90 | nop |  |  |
| 0x72095d | 90 | nop |  |  |
| 0x72095e | 90 | nop |  |  |
| 0x72095f | 90 | nop |  |  |
| 0x720960 | 8b c1 | mov eax, ecx |  |  |
| 0x720962 | 83 c9 ff | or ecx, 0xffffffff |  | eflags |
| 0x720965 | 89 08 | mov dword ptr [eax], ecx |  |  |
| 0x720967 | 89 48 04 | mov dword ptr [eax + 4], ecx |  |  |
| 0x72096a | 89 48 08 | mov dword ptr [eax + 8], ecx |  |  |
| 0x72096d | 33 c9 | xor ecx, ecx |  | eflags |
| 0x72096f | c7 40 0c ff 00 00 00 | mov dword ptr [eax + 0xc], 0xff |  |  |
| 0x720976 | 88 48 10 | mov byte ptr [eax + 0x10], cl |  |  |
| 0x720979 | 88 48 11 | mov byte ptr [eax + 0x11], cl |  |  |
| 0x72097c | 88 48 12 | mov byte ptr [eax + 0x12], cl |  |  |
| 0x72097f | 89 48 18 | mov dword ptr [eax + 0x18], ecx |  |  |
| 0x720982 | 89 48 1c | mov dword ptr [eax + 0x1c], ecx |  |  |
| 0x720985 | c6 40 20 01 | mov byte ptr [eax + 0x20], 1 |  |  |
| 0x720989 | 88 48 21 | mov byte ptr [eax + 0x21], cl |  |  |
| 0x72098c | c7 40 14 8c 56 7f 00 | mov dword ptr [eax + 0x14], 0x7f568c |  |  |
| 0x720993 | c7 40 28 0a 00 00 00 | mov dword ptr [eax + 0x28], 0xa |  |  |
| 0x72099a | 89 48 24 | mov dword ptr [eax + 0x24], ecx |  |  |
| 0x72099d | 89 48 2c | mov dword ptr [eax + 0x2c], ecx |  |  |
| 0x7209a0 | c3 | ret | esp | esp |
| 0x7209a1 | 90 | nop |  |  |
| 0x7209a2 | 90 | nop |  |  |
| 0x7209a3 | 90 | nop |  |  |
| 0x7209a4 | 90 | nop |  |  |
| 0x7209a5 | 90 | nop |  |  |
| 0x7209a6 | 90 | nop |  |  |
| 0x7209a7 | 90 | nop |  |  |
| 0x7209a8 | 90 | nop |  |  |
| 0x7209a9 | 90 | nop |  |  |
| 0x7209aa | 90 | nop |  |  |
| 0x7209ab | 90 | nop |  |  |
| 0x7209ac | 90 | nop |  |  |
| 0x7209ad | 90 | nop |  |  |
| 0x7209ae | 90 | nop |  |  |
| 0x7209af | 90 | nop |  |  |
| 0x7209b0 | 8b 44 24 04 | mov eax, dword ptr [esp + 4] |  |  |
| 0x7209b4 | 8b 51 24 | mov edx, dword ptr [ecx + 0x24] |  |  |
| 0x7209b7 | 3b c2 | cmp eax, edx |  | eflags |
| 0x7209b9 | 73 0e | jae 0x7209c9 | eflags |  |
| 0x7209bb | 8b 49 18 | mov ecx, dword ptr [ecx + 0x18] |  |  |
| 0x7209be | 8b 04 81 | mov eax, dword ptr [ecx + eax*4] |  |  |
| 0x7209c1 | 05 00 02 00 00 | add eax, 0x200 |  | eflags |
| 0x7209c6 | c2 04 00 | ret 4 | esp | esp |
| 0x7209c9 | 33 c0 | xor eax, eax |  | eflags |
| 0x7209cb | c2 04 00 | ret 4 | esp | esp |
| 0x7209ce | 90 | nop |  |  |
| 0x7209cf | 90 | nop |  |  |
| 0x7209d0 | 56 | push esi | esp | esp |
| 0x7209d1 | 8b f1 | mov esi, ecx |  |  |
| 0x7209d3 | e8 28 66 ce ff | call 0x407000 | esp,eip | esp |
| 0x7209d8 | 85 c0 | test eax, eax |  | eflags |
| 0x7209da | 0f 84 9b 00 00 00 | je 0x720a7b | eflags |  |
| 0x7209e0 | a0 64 ed a8 00 | mov al, byte ptr [0xa8ed64] |  |  |
| 0x7209e5 | 84 c0 | test al, al |  | eflags |
| 0x7209e7 | 0f 85 8e 00 00 00 | jne 0x720a7b | eflags |  |
| 0x7209ed | a0 74 ec a8 00 | mov al, byte ptr [0xa8ec74] |  |  |
| 0x7209f2 | 84 c0 | test al, al |  | eflags |
| 0x7209f4 | 0f 84 81 00 00 00 | je 0x720a7b | eflags |  |
| 0x7209fa | 8b 46 0c | mov eax, dword ptr [esi + 0xc] |  |  |
| 0x7209fd | 85 c0 | test eax, eax |  | eflags |
| 0x7209ff | 7e 7a | jle 0x720a7b | eflags |  |
| 0x720a01 | 8b 4e 2c | mov ecx, dword ptr [esi + 0x2c] |  |  |
| 0x720a04 | 85 c9 | test ecx, ecx |  | eflags |
| 0x720a06 | 74 29 | je 0x720a31 | eflags |  |
| 0x720a08 | 8a 46 11 | mov al, byte ptr [esi + 0x11] |  |  |
| 0x720a0b | 84 c0 | test al, al |  | eflags |
| 0x720a0d | 74 11 | je 0x720a20 | eflags |  |
| 0x720a0f | e8 bc 76 ce ff | call 0x4080d0 | esp,eip | esp |
| 0x720a14 | 85 c0 | test eax, eax |  | eflags |
| 0x720a16 | 75 08 | jne 0x720a20 | eflags |  |
| 0x720a18 | 8b 4e 2c | mov ecx, dword ptr [esi + 0x2c] |  |  |

## 交叉引用统计与正反控

- 方法：{"byte_scan": "scan .text raw bytes for 0xE8 rel32 and decode target = next_va + rel32", "capstone_lite": "Cs(detail=False).disasm(skipdata sweep with 0xE8 forced to 5 bytes); independent control, no detail objects retained", "image_base": "0x400000", "text_raw_bytes": 4060045, "text_section": ".text", "text_va": "0x401000", "total_e8_opcodes_scanned": 81715, "total_lite_instructions": 1392592}
- 0x408560: byte_scan=1，capstone_lite=1
  - byte hits: [{"addr": "0x7208ce", "bytes": "e8 8d 7c ce ff", "next_addr": "0x7208d3", "rel32": "0xffce7c8d"}]
  - lite hits: [{"addr": "0x7208ce", "asm": "call 0x408560"}]
- 0x7c9380: byte_scan=6，capstone_lite=6
  - byte hits: [{"addr": "0x408585", "bytes": "e8 f6 0d 3c 00", "next_addr": "0x40858a", "rel32": "0x3c0df6"}, {"addr": "0x7208dc", "bytes": "e8 9f 8a 0a 00", "next_addr": "0x7208e1", "rel32": "0xa8a9f"}, {"addr": "0x7ce869", "bytes": "e8 12 ab ff ff", "next_addr": "0x7ce86e", "rel32": "0xffffab12"}, {"addr": "0x7d277a", "bytes": "e8 01 6c ff ff", "next_addr": "0x7d277f", "rel32": "0xffff6c01"}, {"addr": "0x7d47ce", "bytes": "e8 ad 4b ff ff", "next_addr": "0x7d47d3", "rel32": "0xffff4bad"}, {"addr": "0x7ddacc", "bytes": "e8 af b8 fe ff", "next_addr": "0x7ddad1", "rel32": "0xfffeb8af"}]
  - lite hits: [{"addr": "0x408585", "asm": "call 0x7c9380"}, {"addr": "0x7208dc", "asm": "call 0x7c9380"}, {"addr": "0x7ce869", "asm": "call 0x7c9380"}, {"addr": "0x7d277a", "asm": "call 0x7c9380"}, {"addr": "0x7d47ce", "asm": "call 0x7c9380"}, {"addr": "0x7ddacc", "asm": "call 0x7c9380"}]
- 正控：[{"byte_hit": true, "expected_call_addr": "0x7208ce", "expected_target": "0x408560", "label": "R403_known_call_0x7208ce", "lite_hit": true}, {"byte_hit": true, "expected_call_addr": "0x7208dc", "expected_target": "0x7c9380", "label": "R403_known_call_0x7208dc", "lite_hit": true}]
- 反控：[{"byte_scan_count": 0, "capstone_lite_count": 0, "interpretation": "target+1 control; expected 0 if E8 target decoding is exact", "target": "0x408561"}, {"byte_scan_count": 0, "capstone_lite_count": 0, "interpretation": "target+1 control; expected 0 if E8 target decoding is exact", "target": "0x7c9381"}]

## 段映射校验

{
  "0x408560": {
    "bytes_at_va": "56 8b 71 14 85 f6 8b c2 74 23 57 6a 00 99 68 e8",
    "file_offset": "0x8560",
    "in_section": true,
    "pointer_to_raw_data": "0x1000",
    "raw_size": "0x3e0000",
    "rva": "0x8560",
    "section": ".text",
    "virtual_address": "0x1000",
    "virtual_size": "0x3df38d"
  },
  "0x7208b8": {
    "bytes_at_va": "e8 53 7d ce ff 85 c0 74 31 8b 6f 18 8b 54 24 10",
    "file_offset": "0x3208b8",
    "in_section": true,
    "pointer_to_raw_data": "0x1000",
    "raw_size": "0x3e0000",
    "rva": "0x3208b8",
    "section": ".text",
    "virtual_address": "0x1000",
    "virtual_size": "0x3df38d"
  },
  "0x7208ce": {
    "bytes_at_va": "e8 8d 7c ce ff 6a 00 68 e8 03 00 00 52 50 e8 9f",
    "file_offset": "0x3208ce",
    "in_section": true,
    "pointer_to_raw_data": "0x1000",
    "raw_size": "0x3e0000",
    "rva": "0x3208ce",
    "section": ".text",
    "virtual_address": "0x1000",
    "virtual_size": "0x3df38d"
  },
  "0x7208dc": {
    "bytes_at_va": "e8 9f 8a 0a 00 8b 55 00 89 44 24 14 db 44 24 14",
    "file_offset": "0x3208dc",
    "in_section": true,
    "pointer_to_raw_data": "0x1000",
    "raw_size": "0x3e0000",
    "rva": "0x3208dc",
    "section": ".text",
    "virtual_address": "0x1000",
    "virtual_size": "0x3df38d"
  },
  "0x7c9380": {
    "bytes_at_va": "53 56 8b 44 24 18 0b c0 75 18 8b 4c 24 14 8b 44",
    "file_offset": "0x3c9380",
    "in_section": true,
    "pointer_to_raw_data": "0x1000",
    "raw_size": "0x3e0000",
    "rva": "0x3c9380",
    "section": ".text",
    "virtual_address": "0x1000",
    "virtual_size": "0x3df38d"
  }
}

## 已排除解释 / 仍缺证据

- 已排除：H?：0x7208ce/0x7208dc 调用不存在 —— 已由正控命中排除。；H3：窗口内无 [edx+0x284] 写入 —— 已由 fstp dword ptr [edx+0x284] 指令排除。；H2（常数返回或长度透传）：0x408560 在 0x408575 调 64 位乘法 helper 0x7c8ec0、0x408585 调 64 位除法 helper 0x7c9380，并读取 [ecx+0x14]；不是简单常数或长度透传。；H3（数据流不闭合）：0x7208e4 存 eax 到 [esp+0x14]，0x7208e8 fild，0x7208ec fstp dword ptr [edx+0x284]，形成完整写回链。
- 仍缺：0x408560 不直接读取 WAVEFORMATEX 字段；其 ecx+0x14 输入槽在调用点对应 WAVEFORMATEX 指针输出槽，需由 R401 的结构布局继续确认。；0x408560 不直接读取 nChannels/wBitsPerSample；[ecx+0x14] 在调用点对应格式结构 +0x2c，R401 已证 0x408610 在 0x408749 写 WAVEFORMATEX* 到该槽，但本卡片未证明该槽在 0x7208ce 前未被覆盖，因此'指针值本身作除数'仍是需交叉卡片确认的语义假设。；0x7208e1 的 edx 来自先前计算出的对象指针 [ebp]，本轮未追踪该对象的来源；[edx+0x284] 字段类型/用途仍由其他卡片负责。

## 复算

在本目录运行：`python3 /home/t628/projects/ra2-campaign-forge/_r404/lead/cardB/forensic_b.py`

脚本一次完成 PE hash/段表、0x408560 detail 反汇编、调用点 detail 反汇编、.text 全段 E8 交叉引用及正反控，并重写 evidence.json / facts.md / commands.log。
