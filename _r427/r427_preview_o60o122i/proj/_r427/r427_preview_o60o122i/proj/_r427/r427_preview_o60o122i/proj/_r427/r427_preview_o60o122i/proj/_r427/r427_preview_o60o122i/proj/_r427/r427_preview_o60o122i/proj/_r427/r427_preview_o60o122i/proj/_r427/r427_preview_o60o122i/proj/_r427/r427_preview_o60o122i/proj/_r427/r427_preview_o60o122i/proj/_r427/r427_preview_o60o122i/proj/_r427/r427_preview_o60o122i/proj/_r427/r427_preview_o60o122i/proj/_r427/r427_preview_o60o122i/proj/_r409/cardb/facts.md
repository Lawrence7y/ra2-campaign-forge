# R409 Card B · 0x408610 fmt 分支尺寸计算与 [ebx+0x14] 写入语义 · 实测事实

## 取证基线
- 二进制: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- 符号表 sha256: 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688
- ImageBase: 0x400000; 窗口 VA 0x408610 对应 RVA 0x8610
- 窗口字节数: 464; 窗口 sha256: 320c5f19fe0e48da0dbfc5666b8519f9bf175f12e6676f1f363c8fff7a3a8577
- 线性反汇编指令数: 148; capstone 5.0.7; pefile 2024.8.26
- 符号表 0x408610±0x200 命中数: 0

## 0x4087a0..0x4087d0 逐条反汇编（含字节）
- 0x4087a1  8b 4e 04                  mov ecx, dword ptr [esi + 4]
- 0x4087a4  c7 03 04 00 00 00         mov dword ptr [ebx], 4
- 0x4087aa  0f af c1                  imul eax, ecx
- 0x4087ad  89 4b 08                  mov dword ptr [ebx + 8], ecx
- 0x4087b0  8b 4b 04                  mov ecx, dword ptr [ebx + 4]
- 0x4087b3  83 f9 01                  cmp ecx, 1
- 0x4087b6  89 43 14                  mov dword ptr [ebx + 0x14], eax
- 0x4087b9  74 05                     je 0x4087c0
- 0x4087bb  83 f9 02                  cmp ecx, 2
- 0x4087be  75 06                     jne 0x4087c6
- 0x4087c0  c1 f8 02                  sar eax, 2
- 0x4087c3  89 43 14                  mov dword ptr [ebx + 0x14], eax
- 0x4087c6  c7 44 24 10 01 00 00 00   mov dword ptr [esp + 0x10], 1
- 0x4087ce  8b 7c 24 10               mov edi, dword ptr [esp + 0x10]

## 跟踪操作数全部读写（按地址）
- 0x408760  c7 43 04 01 00 00 00      mov dword ptr [ebx + 4], 1  -> [ebx+4] write op0 size4
- 0x40876a  c7 43 10 02 00 00 00      mov dword ptr [ebx + 0x10], 2  -> [ebx+0x10] write op0 size4
- 0x40877b  c7 43 04 00 00 00 00      mov dword ptr [ebx + 4], 0  -> [ebx+4] write op0 size4
- 0x408782  66 8b 4e 0e               mov cx, word ptr [esi + 0xe]  -> [esi+0xe] read op1 size2
- 0x408789  89 4b 10                  mov dword ptr [ebx + 0x10], ecx  -> [ebx+0x10] write op0 size4
- 0x40878e  66 8b 56 02               mov dx, word ptr [esi + 2]  -> [esi+2] read op1 size2
- 0x408798  89 43 14                  mov dword ptr [ebx + 0x14], eax  -> [ebx+0x14] write op0 size4
- 0x40879b  8b 43 10                  mov eax, dword ptr [ebx + 0x10]  -> [ebx+0x10] read op1 size4
- 0x4087a1  8b 4e 04                  mov ecx, dword ptr [esi + 4]  -> [esi+4] read op1 size4
- 0x4087b0  8b 4b 04                  mov ecx, dword ptr [ebx + 4]  -> [ebx+4] read op1 size4
- 0x4087b6  89 43 14                  mov dword ptr [ebx + 0x14], eax  -> [ebx+0x14] write op0 size4
- 0x4087c3  89 43 14                  mov dword ptr [ebx + 0x14], eax  -> [ebx+0x14] write op0 size4
- 跟踪引用总数: 12

## 关键指令统计
- imul 指令: 2
  - 0x40879e 0f af c2 imul eax, edx widths=[4, 4] types=[1, 1]
  - 0x4087aa 0f af c1 imul eax, ecx widths=[4, 4] types=[1, 1]
- sar 指令: 1
  - 0x4087c0 c1 f8 02 sar eax, 2
- cmp 指令: 11
  - 0x408650 83 f8 0c cmp eax, 0xc
  - 0x408659 81 7c 24 1c 52 49 46 46 cmp dword ptr [esp + 0x1c], 0x46464952
  - 0x408667 81 7c 24 24 57 41 56 45 cmp dword ptr [esp + 0x24], 0x45564157
  - 0x408694 83 f8 08 cmp eax, 8
  - 0x4086a1 3d 66 6d 74 20 cmp eax, 0x20746d66
  - 0x4086a8 3d 64 61 74 61 cmp eax, 0x61746164
  - 0x4086c8 83 f8 12 cmp eax, 0x12
  - 0x408754 66 3d 11 00 cmp ax, 0x11
  - 0x408773 66 3d 01 00 cmp ax, 1
  - 0x4087b3 83 f9 01 cmp ecx, 1
  - 0x4087bb 83 f9 02 cmp ecx, 2
- focus 区 jcc:
  - 0x4087b9 74 05 je 0x4087c0
  - 0x4087be 75 06 jne 0x4087c6
- 写 [ebx+0x14] 总数: 3; 其中 0x4087c3 处: 1

## 正反控
- 正控 0x4087b6: bytes=89 43 14 74 05 83 f9 02 75 06 c1 f8 02 89 43 14 mnemonic=mov op_str=dword ptr [ebx + 0x14], eax imul_opcode=False
- 反控 0x4087b7: bytes=43 14 74 05 83 f9 02 75 06 c1 f8 02 89 43 14 c7 first3=0x4087b7 43 inc ebx | 0x4087b8 14 74 adc al, 0x74 | 0x4087ba 05 83 f9 02 75 add eax, 0x7502f983
- 两者不同: True

## 符号
- 顶层键: source, image_base, text_sha256, diagnostics, classes
- 命中: 0 命中（如实记录）

## WAVEFORMATEX 字段映射（18 字节缓冲，esi 指向）
- esi+0x0: wFormatTag (word, read at 0x408751 cmp ax,0x11 / 0x408773 cmp ax,1)
- esi+0x2: nChannels (word, read at 0x40878e mov dx,[esi+2])
- esi+0x4: nSamplesPerSec (dword, read at 0x4087a1 mov ecx,[esi+4])
- esi+0x8: nAvgBytesPerSec (dword, read at 0x408795 mov eax,[esi+8])
- esi+0xc: nBlockAlign (word, read at 0x40875c mov ax,[esi+0xc])
- esi+0xe: wBitsPerSample (word, read at 0x408782 mov cx,[esi+0xe])

## sar eax,2 触发条件
- 0x4087b0 mov ecx,[ebx+4]
  - 0x408760 mov dword [ebx+4],1 (tag=0x11 path)
  - 0x40877b mov dword [ebx+4],0 (tag=1 path)
- 0x4087b3 cmp ecx,1; 0x4087b9 je 0x4087c0; 0x4087bb cmp ecx,2; 0x4087be jne 0x4087c6
- [ebx+4]==1 -> sar executes (tag=0x11 path); ==2 -> sar executes (value never written in this window); ==0 -> sar skipped (tag=1 path)

## 结论判定（复算得出，非照抄背景）
- 采用解释: H2（计算与 WAVEFORMATEX 字段直接相关）; H1 原始形式被明确排除（见下）; H3/H4 排除。
- imul 链实际位于 0x40879e 与 0x4087aa（各 0f af，32 位 imul），不是背景所述 0x4087b6；0x4087b6 的字节是 89 43 14 (mov [ebx+0x14],eax)。
- 因子: [ebx+0x10] * word[esi+2]=nChannels * dword[esi+4]=nSamplesPerSec（经 edx/ecx 传递，均为 32 位 imul）。
- tag=0x11 路径: [ebx+0x10]=2 -> 2*nChannels*nSamplesPerSec；[ebx+4]=1 -> sar eax,2 -> 最终 (2*nChannels*nSamplesPerSec) >> 2（正数时等效 nChannels*nSamplesPerSec/2 向下取整；不是 /4）。
- tag=1 路径: [ebx+0x10]=word[esi+0xe]>>3 = wBitsPerSample/8 (bytes/sample)；[ebx+4]=0 -> 不 sar -> 最终 (wBitsPerSample/8)*nChannels*nSamplesPerSec。
- 三条写 [ebx+0x14]: 0x408798 先写 dword[esi+8]=nAvgBytesPerSec; 0x4087b6 与 0x4087c3 写 imul 结果; 最终由 sar 条件决定。
- 正反控: 0x40879e/0x4087aa 首字节 0f af 确认 imul；0x4087b6 首字节 89 不是 imul 操作码；0x4087b7 错位反汇编为 inc ebx / adc al,0x74 / add eax,0x7502f983，对齐明显不同。
- 已排除: H3（[ebx+4] 确为条件源，写 1/0，cmp 1/2 明确）、H4（证据充分）、H1 原始形式（[ebx+0x10] 是 dword 非 word；[esi+4] 是 dword nSamplesPerSec 非 word；/4 不成立——sar 仅 tag=0x11 执行且前置因子为 2，等效 (2*n*sr)>>2 即约 /2 向下取整；tag=1 路径不除）。
- 仍缺证据: [ebx+0x14] 上层字段的最终消费点（本窗口外），无法确定语义名是帧数还是字节数; [ebx+4]==2 的写入点在窗口内不存在，来源未知; 符号表 0x408610 附近 0 命中，无函数/字段名可佐证。
