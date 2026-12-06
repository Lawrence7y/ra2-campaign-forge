# R209 s17 IID 分发器族全镜像普查 — 独立复现结论

二进制：`ra2bench/gamemd.exe`，sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`，4825360 B，ImageBase `0x400000`。

## T1 全镜像 cmpsd 配对总量

| 指标 | 实测值 |
|---|---|
| 扫描窗口数（<=64 KiB） | 147 |
| .text 指令总数（disasm_lite） | 1393782 |
| cmpsd 指令总数 | 233 |
| 合格配对数（edi imm 在 .rdata 且差 <24 B） | 225 |
| 不同 edi 常量数 | 29 |
| edi 常量列表 | 0x7e36c0, 0x7e9530, 0x7e9550, 0x7e9a30, 0x7e9a40, 0x7e9a50, 0x7e9a60, 0x7e9a70, 0x7e9a90, 0x7e9ab0, 0x7e9ac0, 0x7e9ae0, 0x7e9b00, 0x7e9b10, 0x7e9b20, 0x7e9b40, 0x7ea6e8, 0x7ea768, 0x7ed358, 0x7f7c20, 0x7f7c70, 0x7f7c80, 0x7f7c90, 0x7f7ca0, 0x7f7cb0, 0x7f7cc0, 0x7f7cd0, 0x7f7ce0, 0x7f7cf0 |

配对记录格式：`(cmpsd地址 <- mov edi 地址, IID VA)`。前 10 条：

```
0x410290 <- mov@0x41027d, iid=0x7f7c90
0x4102a5 <- mov@0x41029c, iid=0x7f7c80
0x4102b9 <- mov@0x4102b0, iid=0x7f7c70
0x4102ce <- mov@0x4102c7, iid=0x7e9ae0
0x4142b8 <- mov@0x4142b1, iid=0x7e9b40
0x429237 <- mov@0x42922e, iid=0x7f7ca0
0x42924a <- mov@0x429243, iid=0x7f7c90
0x4292b9 <- mov@0x4292ab, iid=0x7e36c0
0x4292cb <- mov@0x4292c2, iid=0x7f7c90
0x429318 <- mov@0x42930f, iid=0x7ea6e8
```

## T2 按函数起点分组

填充串（0x90/0xCC 连续段，长度>=1）结束地址数：30997；函数起点锚点取 `mov edi` 地址。
分组数：**125**；分组规模合计 225（与合格配对数 225 一致）。

### TOP1 函数起点 0x4f684e，规模 6

| mov edi 地址 | cmpsd 地址 | IID VA | GUID |
|---|---|---|---|
| 0x4f684c | 0x4f685f | 0x7f7c90 | {00000000-0000-0000-C000-000000000046} |
| 0x4f686b | 0x4f6874 | 0x7ea768 | {941582E0-86DA-11D1-B706-00A024DDAFD1} |
| 0x4f688a | 0x4f6893 | 0x7e9b00 | {CAACF210-86E3-11D1-B706-00A024DDAFD1} |
| 0x4f68a9 | 0x4f68b2 | 0x7f7cd0 | {B196B284-BAB4-101A-B69C-00AA00341D07} |
| 0x4f68c8 | 0x4f68d1 | 0x7f7c70 | {0000010C-0000-0000-C000-000000000046} |
| 0x4f68df | 0x4f68e6 | 0x7f7c80 | {00000109-0000-0000-C000-000000000046} |

### TOP2 函数起点 0x41027f，规模 4

| mov edi 地址 | cmpsd 地址 | IID VA | GUID |
|---|---|---|---|
| 0x41027d | 0x410290 | 0x7f7c90 | {00000000-0000-0000-C000-000000000046} |
| 0x41029c | 0x4102a5 | 0x7f7c80 | {00000109-0000-0000-C000-000000000046} |
| 0x4102b0 | 0x4102b9 | 0x7f7c70 | {0000010C-0000-0000-C000-000000000046} |
| 0x4102c7 | 0x4102ce | 0x7e9ae0 | {170DAC82-12E4-11D2-8175-006008055BB5} |

### TOP3 函数起点 0x5125bf，规模 4

| mov edi 地址 | cmpsd 地址 | IID VA | GUID |
|---|---|---|---|
| 0x5125bd | 0x5125d0 | 0x7f7c90 | {00000000-0000-0000-C000-000000000046} |
| 0x5125dc | 0x5125e5 | 0x7f7c70 | {0000010C-0000-0000-C000-000000000046} |
| 0x5125f0 | 0x5125f9 | 0x7f7c80 | {00000109-0000-0000-C000-000000000046} |
| 0x512607 | 0x51260e | 0x7e9ae0 | {170DAC82-12E4-11D2-8175-006008055BB5} |

### TOP4 函数起点 0x55a9ce，规模 4

| mov edi 地址 | cmpsd 地址 | IID VA | GUID |
|---|---|---|---|
| 0x55a9cc | 0x55a9df | 0x7f7c90 | {00000000-0000-0000-C000-000000000046} |
| 0x55a9f6 | 0x55a9ff | 0x7f7c80 | {00000109-0000-0000-C000-000000000046} |
| 0x55aa0a | 0x55aa13 | 0x7ed358 | {070F3290-9841-11D1-B709-00A024DDAFD1} |
| 0x55aa2c | 0x55aa33 | 0x7f7c70 | {0000010C-0000-0000-C000-000000000046} |

### TOP5 函数起点 0x4a29af，规模 3

| mov edi 地址 | cmpsd 地址 | IID VA | GUID |
|---|---|---|---|
| 0x4a29ad | 0x4a29c0 | 0x7f7c90 | {00000000-0000-0000-C000-000000000046} |
| 0x4a29cc | 0x4a29d5 | 0x7f7cf0 | {0000000C-0000-0000-C000-000000000046} |
| 0x4a29e3 | 0x4a29ea | 0x7e9530 | {0D5CD78E-6470-11D2-9B74-00104B972FE8} |

## T3 地址对齐陷阱

| 读取地址 | dword 值 |
|---|---|
| 0x4142b1 | 0x7e9b40bf |
| 0x4142b2 | 0x7e9b40 |

等于 `0x7e9b40` 的是 **0x4142b2**。`0x4142b0` 起 16 字节裸字节：`00 bf 40 9b 7e 00 33 c0 f3 a7 5f 75 22 85 db 74`。

objdump `0x4142a8..0x4142c4`（rc=0）：

```

/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe:     file format pei-i386


Disassembly of section .text:

004142a8 <.text+0x132a8>:
  4142a8:	c0 7d 3e 57          	sarb   $0x57,0x3e(%ebp)
  4142ac:	b9 04 00 00 00       	mov    $0x4,%ecx
  4142b1:	bf 40 9b 7e 00       	mov    $0x7e9b40,%edi
  4142b6:	33 c0                	xor    %eax,%eax
  4142b8:	f3 a7                	repz cmpsl %es:(%edi),%ds:(%esi)
  4142ba:	5f                   	pop    %edi
  4142bb:	75 22                	jne    0x4142df
  4142bd:	85 db                	test   %ebx,%ebx
  4142bf:	74 19                	je     0x4142da
  4142c1:	8d                   	.byte 0x8d
  4142c2:	83                   	.byte 0x83
  4142c3:	c0                   	.byte 0xc0
```

capstone 逐条字节：

```
004142a8: c07d3e57             sar      byte ptr [ebp + 0x3e], 0x57
004142ac: b904000000           mov      ecx, 4
004142b1: bf409b7e00           mov      edi, 0x7e9b40
004142b6: 33c0                 xor      eax, eax
004142b8: f3a7                 repe cmpsd dword ptr [esi], dword ptr es:[edi]
004142ba: 5f                   pop      edi
004142bb: 7522                 jne      0x4142df
004142bd: 85db                 test     ebx, ebx
004142bf: 7419                 je       0x4142da
```

结论：imm32 的裸字节 `40 9b 7e 00` 位于 0x4142b1，而指令从 0x4142b0（`BF` = `mov edi, imm32`）开始；imm32 操作数本身不对齐指令边界。

## T4 QI 分发器 0x410260..0x4102ff

| 项目 | 实测 |
|---|---|
| mov edi 常量（4 个） | 0x7f7c90@0x41027d, 0x7f7c80@0x41029c, 0x7f7c70@0x4102b0, 0x7e9ae0@0x4102c7 |
| repe cmpsd 站点（4 个） | 0x410290(bytes=f3a7,prefix=[243, 0, 0, 0]), 0x4102a5(bytes=f3a7,prefix=[243, 0, 0, 0]), 0x4102b9(bytes=f3a7,prefix=[243, 0, 0, 0]), 0x4102ce(bytes=f3a7,prefix=[243, 0, 0, 0]) |
| ret 条数与地址 | 3：0x41026f, 0x4102ec, 0x4102f8 |
| eax 立即数写入 | 0x410260 mov eax, dword ptr [esp + 0xc], 0x410269 mov eax, 0x80004003, 0x4102e6 mov eax, 0x80004002, 0x4102ef mov eax, dword ptr [ebx], 0x4102f5 xor eax, eax |
| HRESULT 形态立即数 | 0x80004002, 0x80004003 |
| 末尾 nop 个数 | 5 |
| 下一条真实指令 | 0x410300: mov eax, 1 (bytes=b801000000) |

逐条反汇编：

```
00410260: 8b44240c             mov      eax, dword ptr [esp + 0xc]
00410264: 53                   push     ebx
00410265: 85c0                 test     eax, eax
00410267: 7509                 jne      0x410272
00410269: b803400080           mov      eax, 0x80004003
0041026e: 5b                   pop      ebx
0041026f: c20c00               ret      0xc
00410272: 8b54240c             mov      edx, dword ptr [esp + 0xc]
00410276: 56                   push     esi
00410277: 57                   push     edi
00410278: b904000000           mov      ecx, 4
0041027d: bf907c7f00           mov      edi, 0x7f7c90
00410282: 8bf2                 mov      esi, edx
00410284: 33db                 xor      ebx, ebx
00410286: c70000000000         mov      dword ptr [eax], 0
0041028c: 8b5c2410             mov      ebx, dword ptr [esp + 0x10]
00410290: f3a7                 repe cmpsd dword ptr [esi], dword ptr es:[edi]
00410292: 7502                 jne      0x410296
00410294: 8918                 mov      dword ptr [eax], ebx
00410296: 55                   push     ebp
00410297: b904000000           mov      ecx, 4
0041029c: bf807c7f00           mov      edi, 0x7f7c80
004102a1: 8bf2                 mov      esi, edx
004102a3: 33ed                 xor      ebp, ebp
004102a5: f3a7                 repe cmpsd dword ptr [esi], dword ptr es:[edi]
004102a7: 7502                 jne      0x4102ab
004102a9: 8918                 mov      dword ptr [eax], ebx
004102ab: b904000000           mov      ecx, 4
004102b0: bf707c7f00           mov      edi, 0x7f7c70
004102b5: 8bf2                 mov      esi, edx
004102b7: 33ed                 xor      ebp, ebp
004102b9: f3a7                 repe cmpsd dword ptr [esi], dword ptr es:[edi]
004102bb: 5d                   pop      ebp
004102bc: 7502                 jne      0x4102c0
004102be: 8918                 mov      dword ptr [eax], ebx
004102c0: 8bf2                 mov      esi, edx
004102c2: b904000000           mov      ecx, 4
004102c7: bfe09a7e00           mov      edi, 0x7e9ae0
004102cc: 33d2                 xor      edx, edx
004102ce: f3a7                 repe cmpsd dword ptr [esi], dword ptr es:[edi]
004102d0: 5f                   pop      edi
004102d1: 5e                   pop      esi
004102d2: 750d                 jne      0x4102e1
004102d4: 85db                 test     ebx, ebx
004102d6: 7405                 je       0x4102dd
004102d8: 8d4b04               lea      ecx, [ebx + 4]
004102db: eb02                 jmp      0x4102df
004102dd: 33c9                 xor      ecx, ecx
004102df: 8908                 mov      dword ptr [eax], ecx
004102e1: 833800               cmp      dword ptr [eax], 0
004102e4: 7509                 jne      0x4102ef
004102e6: b802400080           mov      eax, 0x80004002
004102eb: 5b                   pop      ebx
004102ec: c20c00               ret      0xc
004102ef: 8b03                 mov      eax, dword ptr [ebx]
004102f1: 53                   push     ebx
004102f2: ff5004               call     dword ptr [eax + 4]
004102f5: 33c0                 xor      eax, eax
004102f7: 5b                   pop      ebx
004102f8: c20c00               ret      0xc
004102fb: 90                   nop      
004102fc: 90                   nop      
004102fd: 90                   nop      
004102fe: 90                   nop      
004102ff: 90                   nop      
```

## T5 消费侧真调用 0x67d340..0x67d3a8

| 项目 | 地址 |
|---|---|
| push 0x7f7c80 | 0x67d36e |
| QI 虚调用 `call dword ptr [ecx]` | 0x67d376 |
| 随后被调函数（`call ebp` @ 0x67d386，ebp=[0x7e15f4]） | OleSaveToStream @ 0x7e15f4 |
| Release 虚调用 `call dword ptr [ecx+8]` | 0x67d397 |
| `cmp eax, edi` | 0x67d345, 0x67d359, 0x67d378, 0x67d388, 0x67d39a |
| 条件跳转 | 0x67d347 jl 0x67d42a, 0x67d37a jl 0x67d42a, 0x67d38a jl 0x67d42a, 0x67d39c jl 0x67d42a |
| 本段所在函数起点（填充串启发式） | 0x67d31e |
| edi 最近一次写入 | 0x67d333: xor edi, edi (bytes=33ff) |

逐条反汇编：

```
0067d340: 2424                 and      al, 0x24
0067d342: ff5110               call     dword ptr [ecx + 0x10]
0067d345: 3bc7                 cmp      eax, edi
0067d347: 0f8cdd000000         jl       0x67d42a
0067d34d: 8b442414             mov      eax, dword ptr [esp + 0x14]
0067d351: 8b2df4157e00         mov      ebp, dword ptr [0x7e15f4]
0067d357: 33db                 xor      ebx, ebx
0067d359: 3bc7                 cmp      eax, edi
0067d35b: 7e4e                 jle      0x67d3ab
0067d35d: a154418b00           mov      eax, dword ptr [0x8b4154]
0067d362: 897c2410             mov      dword ptr [esp + 0x10], edi
0067d366: 8d542410             lea      edx, [esp + 0x10]
0067d36a: 8b0498               mov      eax, dword ptr [eax + ebx*4]
0067d36d: 52                   push     edx
0067d36e: 68807c7f00           push     0x7f7c80
0067d373: 50                   push     eax
0067d374: 8b08                 mov      ecx, dword ptr [eax]
0067d376: ff11                 call     dword ptr [ecx]
0067d378: 3bc7                 cmp      eax, edi
0067d37a: 0f8caa000000         jl       0x67d42a
0067d380: 8b442410             mov      eax, dword ptr [esp + 0x10]
0067d384: 56                   push     esi
0067d385: 50                   push     eax
0067d386: ffd5                 call     ebp
0067d388: 3bc7                 cmp      eax, edi
0067d38a: 0f8c9a000000         jl       0x67d42a
0067d390: 8b442410             mov      eax, dword ptr [esp + 0x10]
0067d394: 50                   push     eax
0067d395: 8b08                 mov      ecx, dword ptr [eax]
0067d397: ff5108               call     dword ptr [ecx + 8]
0067d39a: 3bc7                 cmp      eax, edi
0067d39c: 0f8c88000000         jl       0x67d42a
0067d3a2: 8b442414             mov      eax, dword ptr [esp + 0x14]
0067d3a6: 43                   inc      ebx
```

edi 来源窗口（函数起点前推至多 1 KiB）逐条：

```
0067d320: 8b0de0718800         mov      ecx, dword ptr [0x8871e0]
0067d326: 56                   push     esi
0067d327: e80474ffff           call     0x674730
0067d32c: a160418b00           mov      eax, dword ptr [0x8b4160]
0067d331: 8b0e                 mov      ecx, dword ptr [esi]
0067d333: 33ff                 xor      edi, edi
0067d335: 8d542414             lea      edx, [esp + 0x14]
0067d339: 57                   push     edi
0067d33a: 6a04                 push     4
0067d33c: 52                   push     edx
0067d33d: 56                   push     esi
0067d33e: 89442424             mov      dword ptr [esp + 0x24], eax
```

## T6 IAT 槽解析（独立解析 PE 导入目录）

ImportDir RVA=0x7955c0 size=0x154，描述符 16 个，导入槽 372 个。

| 槽 VA | DLL | 函数 |
|---|---|---|
| 0x7e15f4 | ole32.dll | OleSaveToStream |
| 0x7e15f8 | ole32.dll | OleLoadFromStream |
| 0x7e15f0 | ole32.dll | CLSIDFromString |
| 0x7e15fc | ole32.dll | CoCreateInstance |

## 自测（正反控）

| 用例 | 判据 | 结果 |
|---|---|---|
| 正控 | 0x4102b0 = `mov edi,0x7f7c70` 且被 T1 合格配对命中 | PASS |
| 反控1 | 去掉 .rdata 约束后配对数显著变大：225 -> 225 | FAIL（全局非 .rdata 的 `mov edi,imm` 有 1362/1655 个，但 cmpsd 邻域内恰好全为 .rdata；区间判断有效但在本样本上冗余） |
| 反控2 | 阈值 24->2：225 -> 0，变小（结构性 0：`mov edi,imm32` 占 5 B，delta<2 不可能成立） | PASS |
| 反控3 | dw(4142b1)=0x7e9b40bf != dw(4142b2)=0x7e9b40 且其一为 0x7e9b40 | PASS |

## 方法约束落地

- 全 .text 只用 `disasm_lite()`，按 147 个 <=64 KiB 窗口流式扫描，`detail=False`；窗口间以“最后一条被接受指令末尾”衔接，无遗漏。
- `detail=True` 仅用于 T3/T4/T5 的小切片（<=1 KiB）。
- 函数起点由连续 0x90/0xCC 填充串结束地址给出，取 <= 锚点地址的最大者。
- 所有数字由本次运行实测写入，未引用卡片中的示例数值。
