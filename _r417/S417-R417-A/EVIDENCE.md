# S417-R417-A 静态取证证据（EVIDENCE.md）

## 0. 元信息
- exe: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- sha256_expected: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- sha256_match: True
- file_size: 4825360
- ImageBase: 0x00400000
- 工具: pefile + capstone(CS_MODE_32, detail=True 仅用于小窗口/命中点)
- 对齐策略: 全节扫描用 bytes.find 做原始字节候选，候选点自身作为指令起点以 detail=True 重开；
  仅当首条指令 size==6、opcode==c706、imm 与目标值相等且操作数类型为 IMM 时才计为写点；未通过者丢弃。
  不对 .text 整节开 detail=True，不驻留全节指令对象。

## 1. 节表摘要（含节 raw 内容 sha256）
- .text: VA=0x00401000 VSize=0x3df38d RawPtr=0x00001000 RawSize=0x003e0000 sha256=c0368a179f6e1a0f85bf94ebeb3a3e62efc8b1a2000abe164e5e1c61714eb738
- .rdata: VA=0x007e1000 VSize=0x30074 RawPtr=0x003e1000 RawSize=0x00031000 sha256=efce5b84ebf6fbb2dce20c3a065b35c5681e41fdd5185b10fcde17d21974d2d7
- .data: VA=0x00812000 VSize=0x367be4 RawPtr=0x00412000 RawSize=0x0006c000 sha256=c67eaa0fffa56fe7f2ef2eaaccfd1e1c7e0b5078cc36666a9c674323d7d5d465
- .rsrc: VA=0x00b7a000 VSize=0x18128 RawPtr=0x0047e000 RawSize=0x00019000 sha256=02259fd60cbdbd5b7526e51618f4f7058837bda1a4c8f3df1d93481d97a5a31b
- .detour: VA=0x00b93000 VSize=0x2718 RawPtr=0x00497000 RawSize=0x00003000 sha256=5caa9431b4fca0b07f12e1d2154d4b36bb01649c6ce7357f8249b93a616a4ab5

## 2. 0x4019a0 逐指令反汇编（detail=True 小窗口 0x400B，遇 ret 停）
- 指令条数: 17；末地址: 0x004019d8（ret 4）
- 原始字节前 32B: 568bf18d4e58c706b0167e00c7466400000000e8989403008bcec70668167e00
  0x004019a0  56                   push esi
  0x004019a1  8bf1                 mov esi, ecx
  0x004019a3  8d4e58               lea ecx, [esi + 0x58]
  0x004019a6  c706b0167e00         mov dword ptr [esi], 0x7e16b0
  0x004019ac  c7466400000000       mov dword ptr [esi + 0x64], 0
  0x004019b3  e898940300           call 0x43ae50
  0x004019b8  8bce                 mov ecx, esi
  0x004019ba  c70668167e00         mov dword ptr [esi], 0x7e1668
  0x004019c0  e8bb010300           call 0x431b80
  0x004019c5  f644240801           test byte ptr [esp + 8], 1
  0x004019ca  7409                 je 0x4019d5
  0x004019cc  56                   push esi
  0x004019cd  e86b713c00           call 0x7c8b3d
  0x004019d2  83c404               add esp, 4
  0x004019d5  8bc6                 mov eax, esi
  0x004019d7  5e                   pop esi
  0x004019d8  c20400               ret 4

### 2.1 c706 写点与两次写回之间的对象指针变化
- c706 指令在函数内的序号: [3, 7]
  写点 0x004019a6 bytes=c706b0167e00 mnem=mov ops=dword ptr [esi], 0x7e16b0 size=6 operands=MEM(esi+None*1+0),IMM(0x7e16b0)
  写点 0x004019ba bytes=c70668167e00 mnem=mov ops=dword ptr [esi], 0x7e1668 size=6 operands=MEM(esi+None*1+0),IMM(0x7e1668)
- 两次写回之间指令数: 3
    0x004019ac  c7466400000000       mov dword ptr [esi + 0x64], 0
    0x004019b3  e898940300           call 0x43ae50
    0x004019b8  8bce                 mov ecx, esi
- 对象指针变化候选指令: ['0x4019b8 mov ecx, esi']
- 最终 vptr（ret 前最后一次 [esi] 写）: 见上表最后一次 c706；

## 3. 正控复现
- 0x4019a6 bytes=c706b0167e00 expect=c706b0167e00 -> True
- c70668167e00 在 0x4019a0 函数窗口内命中地址: ['0x4019ba']
- 0x7cbe56 bytes=a1c08bb700 expect=a1c08bb700 -> True; insn=mov eax, dword ptr [0xb78bc0] (expect mov eax,[0xb78bc0])
- 0x7cbe73 bytes=ffd0 expect=ffd0 -> True; insn=call eax (expect call eax)

## 4. 全 .text 扫描：写点 / LE32 引用 / 错锚反控
- vptrA 0x007e16b0: text_LE32_hits=207 ['0x4014b0', '0x40154b', '0x4019a8', '0x406c6b', '0x428d67', '0x428db0', '0x45f100', '0x45f12d', '0x45fc2e', '0x45fc90', '0x45fdf7', '0x45fe1f', '0x465a1c', '0x465ab9', '0x473a14', '0x473a51', '0x473a9d', '0x473ea4', '0x473f66', '0x473f8c', '0x479534', '0x49c053', '0x49c51c', '0x49c56a', '0x49ca63', '0x49d1c0', '0x49d364', '0x49d42e', '0x49d651', '0x49db40', '0x49e37e', '0x4a393c', '0x4a39e3', '0x4b6c61', '0x4b9662', '0x4c491d', '0x4c9187', '0x4f1baf', '0x4f1c72', '0x4f1dfe', '0x4f1e8f', '0x4f3009', '0x4f37d2', '0x52c708', '0x52c7d5', '0x52c873', '0x52cc80', '0x52cd41', '0x52ceef', '0x52cfd6', '0x52d006', '0x530483', '0x530b8d', '0x5311b1', '0x53121c', '0x531643', '0x5317a4', '0x53181d', '0x531856', '0x53187f', '0x533ec4', '0x533f11', '0x53511b', '0x5351be', '0x535289', '0x535a78', '0x537d44', '0x537d9f', '0x538c92', '0x538d0b', '0x538fa1', '0x539019', '0x5466e2', '0x5467fd', '0x5468ad', '0x546991', '0x546cc0', '0x5470dc', '0x5540bb', '0x5592f6', '0x55963d', '0x55ce59', '0x5962c3', '0x5979c7', '0x597cc5', '0x597d08', '0x597f04', '0x597f48', '0x5b3e5c', '0x5b416d', '0x5b4235', '0x5b8ba0', '0x5b9e9e', '0x5ba930', '0x5bfb2e', '0x5c06ee', '0x5c075a', '0x5c13a0', '0x5c1439', '0x5cb5cf', '0x5cb68b', '0x5ccbe7', '0x5ccdfc', '0x5ce5fb', '0x5ce76c', '0x5cf0ab', '0x5cf3a9', '0x5cf5bc', '0x5d3049', '0x5d3090', '0x5d5c5f', '0x5d6867', '0x5d7c99', '0x5e53a7', '0x5e65fe', '0x5e66a0', '0x5e7868', '0x5e7c53', '0x5e7e3d', '0x5f7b2c', '0x5f7ca2', '0x5f7d4a', '0x5f7e4c', '0x5f7f80', '0x5f801c', '0x5f8252', '0x5f8433', '0x5f8462', '0x5f85f3', '0x5f8622', '0x5f87f7', '0x5f8826', '0x5f8a13', '0x5f8a42', '0x5f8ca9', '0x5f8e74', '0x5f8fde', '0x5f8ffd', '0x5fb01b', '0x5fba4f', '0x5feec8', '0x641e7e', '0x641eb3', '0x642010', '0x6420f0', '0x65f6da', '0x668bba', '0x679d55', '0x679e64', '0x679f1a', '0x683ccd', '0x6867df', '0x686857', '0x6875b4', '0x6878e2', '0x687c97', '0x687d4c', '0x687d9d', '0x68eb62', '0x690778', '0x690a95', '0x690b65', '0x6947bb', '0x694ad5', '0x6951af', '0x6953ce', '0x695421', '0x69548f', '0x697a39', '0x698c7c', '0x69994f', '0x69a1b6', '0x69a942', '0x69e0cc', '0x69e4d0', '0x69e6da', '0x69e710', '0x69e77c', '0x6b5509', '0x6b9d6c', '0x6ba0e6', '0x6c9bea', '0x6c9c2f', '0x71dd45', '0x7208fd', '0x72aee5', '0x7347dc', '0x734922', '0x734cb8', '0x734cf4', '0x74b5e5', '0x759520', '0x768efa', '0x7690f8', '0x76c6a2', '0x76d741', '0x76d848', '0x76fc23', '0x76fce3', '0x778465', '0x788382', '0x7af9c0', '0x7afc77', '0x7afe8d', '0x7b04d6', '0x7b051f', '0x7b0568']
- vptrA 0x007e16b0: text_c706_hits=6 ['0x4019a6', '0x473a12', '0x473a4f', '0x473a9b', '0x535a76', '0x75951e']
- vptrA 0x007e16b0: rdata_LE32_hits=0 []
    detail@0x4019a6: mov dword ptr [esi], 0x7e16b0 bytes=c706b0167e00 size=6 verified=True
    detail@0x473a12: mov dword ptr [esi], 0x7e16b0 bytes=c706b0167e00 size=6 verified=True
    detail@0x473a4f: mov dword ptr [esi], 0x7e16b0 bytes=c706b0167e00 size=6 verified=True
    detail@0x473a9b: mov dword ptr [esi], 0x7e16b0 bytes=c706b0167e00 size=6 verified=True
    detail@0x535a76: mov dword ptr [esi], 0x7e16b0 bytes=c706b0167e00 size=6 verified=True
    detail@0x75951e: mov dword ptr [esi], 0x7e16b0 bytes=c706b0167e00 size=6 verified=True
- vptrB 0x007e1668: text_LE32_hits=222 ['0x4014c8', '0x401563', '0x401955', '0x4019bc', '0x406c83', '0x428d83', '0x428dc9', '0x45f11c', '0x45f146', '0x45fb20', '0x465a35', '0x465ad5', '0x473ee4', '0x473fa1', '0x479552', '0x47a9e5', '0x47aa12', '0x47aa3e', '0x49c06f', '0x49c53a', '0x49c588', '0x49ca84', '0x49d1d5', '0x49d379', '0x49d443', '0x49d666', '0x49db58', '0x49e396', '0x4a3955', '0x4a39fc', '0x4b6c74', '0x4b9680', '0x4c493b', '0x4c91a0', '0x4f1bc7', '0x4f1c8a', '0x4f1e16', '0x4f1eab', '0x4f301f', '0x4f37eb', '0x52cc95', '0x52cd56', '0x52cf07', '0x52cff2', '0x52d00b', '0x53049b', '0x530a78', '0x530b10', '0x530ba5', '0x53165f', '0x5317b9', '0x531835', '0x53186e', '0x531894', '0x533edc', '0x533f29', '0x53512c', '0x535a62', '0x535a8c', '0x537d62', '0x537db7', '0x538cab', '0x538d24', '0x538f48', '0x5466f7', '0x546736', '0x546cdf', '0x5470f5', '0x559312', '0x559656', '0x55ce5e', '0x5962db', '0x5979df', '0x597cdd', '0x597d20', '0x597f1c', '0x597f60', '0x5b3e74', '0x5b4185', '0x5b424d', '0x5b8bb9', '0x5b9eb7', '0x5ba952', '0x5bfb4b', '0x5c0707', '0x5c0773', '0x5c13b8', '0x5c1451', '0x5cb5e8', '0x5cb6a4', '0x5ccc00', '0x5cce15', '0x5ce613', '0x5ce784', '0x5cf0c3', '0x5cf3c5', '0x5cf5d4', '0x5d305e', '0x5d30a5', '0x5d5c74', '0x5d687c', '0x5d7cb7', '0x5e53c5', '0x5e6616', '0x5e66b8', '0x5e7883', '0x5e7c6f', '0x5e7e58', '0x5f7b3d', '0x5f7cc1', '0x5f7d69', '0x5f7e61', '0x5f7f9f', '0x5f803b', '0x5f8267', '0x5f8451', '0x5f8477', '0x5f8611', '0x5f8633', '0x5f8815', '0x5f8837', '0x5f8a31', '0x5f8a57', '0x5f8cc7', '0x5f8e89', '0x5f8ff3', '0x5f9019', '0x5fb034', '0x5fba6b', '0x5feee1', '0x641e97', '0x641ecc', '0x642028', '0x642108', '0x65f6f2', '0x668bd2', '0x679d6d', '0x679e7c', '0x679f33', '0x683ce5', '0x6867f7', '0x68686f', '0x6875d2', '0x687905', '0x687cb5', '0x687d68', '0x687db5', '0x68eb7a', '0x690791', '0x690aaa', '0x690b7a', '0x6947d3', '0x694af1', '0x6951cb', '0x6953e6', '0x695439', '0x6954a7', '0x697a49', '0x698c95', '0x699967', '0x69a1ce', '0x69a95a', '0x69e0e5', '0x69e4e5', '0x69e6ef', '0x69e725', '0x69e795', '0x6b5522', '0x6b9d84', '0x6ba0fe', '0x6c9c02', '0x6c9c47', '0x71dd5a', '0x720919', '0x72aefe', '0x7347f8', '0x73493e', '0x734cd0', '0x734d0c', '0x74b5fe', '0x759534', '0x764af7', '0x764b13', '0x764f12', '0x7650ed', '0x7651a2', '0x76529e', '0x76535d', '0x7654ed', '0x765562', '0x7655ee', '0x768f16', '0x769114', '0x76c6ba', '0x76d759', '0x76fc3c', '0x76fcfc', '0x778481', '0x7789e3', '0x778aa6', '0x778b8a', '0x778f16', '0x77975d', '0x779813', '0x77992d', '0x77996d', '0x779a23', '0x779b3d', '0x779c7a', '0x779dbb', '0x779efa', '0x77a03b', '0x77a47b', '0x7883a0', '0x7af9e7', '0x7afc9c', '0x7afd09', '0x7afd76', '0x7afea5', '0x7b04eb', '0x7b0534', '0x7b057d']
- vptrB 0x007e1668: text_c706_hits=7 ['0x401953', '0x4019ba', '0x47a9e3', '0x47aa10', '0x47aa3c', '0x535a8a', '0x759532']
- vptrB 0x007e1668: rdata_LE32_hits=0 []
    detail@0x401953: mov dword ptr [esi], 0x7e1668 bytes=c70668167e00 size=6 verified=True
    detail@0x4019ba: mov dword ptr [esi], 0x7e1668 bytes=c70668167e00 size=6 verified=True
    detail@0x47a9e3: mov dword ptr [esi], 0x7e1668 bytes=c70668167e00 size=6 verified=True
    detail@0x47aa10: mov dword ptr [esi], 0x7e1668 bytes=c70668167e00 size=6 verified=True
    detail@0x47aa3c: mov dword ptr [esi], 0x7e1668 bytes=c70668167e00 size=6 verified=True
    detail@0x535a8a: mov dword ptr [esi], 0x7e1668 bytes=c70668167e00 size=6 verified=True
    detail@0x759532: mov dword ptr [esi], 0x7e1668 bytes=c70668167e00 size=6 verified=True
- neg_random_rdata 0x007e1000: text_LE32_hits=2 ['0x77420f', '0x7c88c2']
- neg_random_rdata 0x007e1000: text_c706_hits=0 []
- neg_random_rdata 0x007e1000: rdata_LE32_hits=0 []

## 5. vptr 槽结构与错锚检查（同口径，取 24 dword）
--- base 0x007e16b0 ---
  slot[00] @0x007e16b0 = 0x004019a0 in_text=True
  slot[01] @0x007e16b4 = 0x00401940 in_text=True
  slot[02] @0x007e16b8 = 0x00473fc0 in_text=True
  slot[03] @0x007e16bc = 0x0065d150 in_text=True
  slot[04] @0x007e16c0 = 0x0065d190 in_text=True
  slot[05] @0x007e16c4 = 0x00473c50 in_text=True
  slot[06] @0x007e16c8 = 0x00473cd0 in_text=True
  slot[07] @0x007e16cc = 0x00473d10 in_text=True
  slot[08] @0x007e16d0 = 0x00401980 in_text=True
  slot[09] @0x007e16d4 = 0x00473b10 in_text=True
  slot[10] @0x007e16d8 = 0x00473ba0 in_text=True
  slot[11] @0x007e16dc = 0x00473c00 in_text=True
  slot[12] @0x007e16e0 = 0x00473ae0 in_text=True
  slot[13] @0x007e16e4 = 0x00473ce0 in_text=True
  slot[14] @0x007e16e8 = 0x00473e50 in_text=True
  slot[15] @0x007e16ec = 0x00473f00 in_text=True
  slot[16] @0x007e16f0 = 0x00473ab0 in_text=True
  slot[17] @0x007e16f4 = 0x00000000 in_text=False
  slot[18] @0x007e16f8 = 0x00000000 in_text=False
  slot[19] @0x007e16fc = 0x404e0000 in_text=False
  slot[20] @0x007e1700 = 0xa2529d39 in_text=False
  slot[21] @0x007e1704 = 0x3f91df46 in_text=False
  slot[22] @0x007e1708 = 0x00000000 in_text=False
  slot[23] @0x007e170c = 0x40000000 in_text=False
  consecutive_text_slots_from_base=17
  terminating dword: slot_index=17 addr=0x007e16f4 value=0x00000000
--- base 0x007e1668 ---
  slot[00] @0x007e1668 = 0x00401950 in_text=True
  slot[01] @0x007e166c = 0x00401940 in_text=True
  slot[02] @0x007e1670 = 0x0047ae10 in_text=True
  slot[03] @0x007e1674 = 0x0065d150 in_text=True
  slot[04] @0x007e1678 = 0x0065d190 in_text=True
  slot[05] @0x007e167c = 0x00431f10 in_text=True
  slot[06] @0x007e1680 = 0x00431f30 in_text=True
  slot[07] @0x007e1684 = 0x0047aab0 in_text=True
  slot[08] @0x007e1688 = 0x0047af10 in_text=True
  slot[09] @0x007e168c = 0x004322a0 in_text=True
  slot[10] @0x007e1690 = 0x004324b0 in_text=True
  slot[11] @0x007e1694 = 0x004325a0 in_text=True
  slot[12] @0x007e1698 = 0x00432050 in_text=True
  slot[13] @0x007e169c = 0x004325c0 in_text=True
  slot[14] @0x007e16a0 = 0x0065d1f0 in_text=True
  slot[15] @0x007e16a4 = 0x0065d240 in_text=True
  slot[16] @0x007e16a8 = 0x0065ca70 in_text=True
  slot[17] @0x007e16ac = 0x007fa590 in_text=False
  slot[18] @0x007e16b0 = 0x004019a0 in_text=True
  slot[19] @0x007e16b4 = 0x00401940 in_text=True
  slot[20] @0x007e16b8 = 0x00473fc0 in_text=True
  slot[21] @0x007e16bc = 0x0065d150 in_text=True
  slot[22] @0x007e16c0 = 0x0065d190 in_text=True
  slot[23] @0x007e16c4 = 0x00473c50 in_text=True
  consecutive_text_slots_from_base=23
  terminating dword: slot_index=17 addr=0x007e16ac value=0x007fa590

### 5.1 错锚 +/-1/2/4 同类计数
  vptrA anchor 0x007e16ac (d=-4): consecutive_text_slots=0, first_slot=0x007fa590
  vptrA anchor 0x007e16ae (d=-2): consecutive_text_slots=0, first_slot=0x19a0007f
  vptrA anchor 0x007e16af (d=-1): consecutive_text_slots=0, first_slot=0x4019a000
  vptrA anchor 0x007e16b1 (d=+1): consecutive_text_slots=0, first_slot=0x40004019
  vptrA anchor 0x007e16b2 (d=+2): consecutive_text_slots=0, first_slot=0x19400040
  vptrA anchor 0x007e16b4 (d=+4): consecutive_text_slots=16, first_slot=0x00401940
  vptrB anchor 0x007e1664 (d=-4): consecutive_text_slots=0, first_slot=0x007fa4d8
  vptrB anchor 0x007e1666 (d=-2): consecutive_text_slots=0, first_slot=0x1950007f
  vptrB anchor 0x007e1667 (d=-1): consecutive_text_slots=0, first_slot=0x40195000
  vptrB anchor 0x007e1669 (d=+1): consecutive_text_slots=0, first_slot=0x40004019
  vptrB anchor 0x007e166a (d=+2): consecutive_text_slots=0, first_slot=0x19400040
  vptrB anchor 0x007e166c (d=+4): consecutive_text_slots=16, first_slot=0x00401940

### 5.2 逐槽交叉引用（槽值作为 .text 立即数 / 作为 c706 写回 / 作为 .rdata LE32）
  vptrA slot[00] val=0x004019a0: text_LE32=0 [] c706_w=0 [] rdata_LE32=1 ['0x7e16b0']
  vptrA slot[01] val=0x00401940: text_LE32=0 [] c706_w=0 [] rdata_LE32=4 ['0x7e166c', '0x7e16b4', '0x7e3a30', '0x7f0908']
  vptrA slot[02] val=0x00473fc0: text_LE32=0 [] c706_w=0 [] rdata_LE32=1 ['0x7e16b8']
  vptrA slot[03] val=0x0065d150: text_LE32=0 [] c706_w=0 [] rdata_LE32=4 ['0x7e1674', '0x7e16bc', '0x7e3a38', '0x7f0910']
  vptrA slot[04] val=0x0065d190: text_LE32=0 [] c706_w=0 [] rdata_LE32=4 ['0x7e1678', '0x7e16c0', '0x7e3a3c', '0x7f0914']
  vptrA slot[05] val=0x00473c50: text_LE32=0 [] c706_w=0 [] rdata_LE32=1 ['0x7e16c4']
  vptrA slot[06] val=0x00473cd0: text_LE32=0 [] c706_w=0 [] rdata_LE32=1 ['0x7e16c8']
  vptrA slot[07] val=0x00473d10: text_LE32=0 [] c706_w=0 [] rdata_LE32=1 ['0x7e16cc']
  vptrA slot[08] val=0x00401980: text_LE32=0 [] c706_w=0 [] rdata_LE32=1 ['0x7e16d0']
  vptrA slot[09] val=0x00473b10: text_LE32=0 [] c706_w=0 [] rdata_LE32=1 ['0x7e16d4']
  vptrA slot[10] val=0x00473ba0: text_LE32=0 [] c706_w=0 [] rdata_LE32=1 ['0x7e16d8']
  vptrA slot[11] val=0x00473c00: text_LE32=0 [] c706_w=0 [] rdata_LE32=1 ['0x7e16dc']
  vptrA slot[12] val=0x00473ae0: text_LE32=0 [] c706_w=0 [] rdata_LE32=1 ['0x7e16e0']
  vptrA slot[13] val=0x00473ce0: text_LE32=0 [] c706_w=0 [] rdata_LE32=1 ['0x7e16e4']
  vptrA slot[14] val=0x00473e50: text_LE32=0 [] c706_w=0 [] rdata_LE32=1 ['0x7e16e8']
  vptrA slot[15] val=0x00473f00: text_LE32=0 [] c706_w=0 [] rdata_LE32=1 ['0x7e16ec']
  vptrA slot[16] val=0x00473ab0: text_LE32=0 [] c706_w=0 [] rdata_LE32=1 ['0x7e16f0']
  vptrB slot[00] val=0x00401950: text_LE32=0 [] c706_w=0 [] rdata_LE32=1 ['0x7e1668']
  vptrB slot[01] val=0x00401940: text_LE32=0 [] c706_w=0 [] rdata_LE32=4 ['0x7e166c', '0x7e16b4', '0x7e3a30', '0x7f0908']
  vptrB slot[02] val=0x0047ae10: text_LE32=0 [] c706_w=0 [] rdata_LE32=1 ['0x7e1670']
  vptrB slot[03] val=0x0065d150: text_LE32=0 [] c706_w=0 [] rdata_LE32=4 ['0x7e1674', '0x7e16bc', '0x7e3a38', '0x7f0910']
  vptrB slot[04] val=0x0065d190: text_LE32=0 [] c706_w=0 [] rdata_LE32=4 ['0x7e1678', '0x7e16c0', '0x7e3a3c', '0x7f0914']
  vptrB slot[05] val=0x00431f10: text_LE32=0 [] c706_w=0 [] rdata_LE32=2 ['0x7e167c', '0x7e3a40']
  vptrB slot[06] val=0x00431f30: text_LE32=0 [] c706_w=0 [] rdata_LE32=2 ['0x7e1680', '0x7e3a44']
  vptrB slot[07] val=0x0047aab0: text_LE32=0 [] c706_w=0 [] rdata_LE32=1 ['0x7e1684']
  vptrB slot[08] val=0x0047af10: text_LE32=0 [] c706_w=0 [] rdata_LE32=1 ['0x7e1688']
  vptrB slot[09] val=0x004322a0: text_LE32=0 [] c706_w=0 [] rdata_LE32=2 ['0x7e168c', '0x7e3a50']
  vptrB slot[10] val=0x004324b0: text_LE32=0 [] c706_w=0 [] rdata_LE32=2 ['0x7e1690', '0x7e3a54']
  vptrB slot[11] val=0x004325a0: text_LE32=0 [] c706_w=0 [] rdata_LE32=2 ['0x7e1694', '0x7e3a58']
  vptrB slot[12] val=0x00432050: text_LE32=0 [] c706_w=0 [] rdata_LE32=2 ['0x7e1698', '0x7e3a5c']
  vptrB slot[13] val=0x004325c0: text_LE32=0 [] c706_w=0 [] rdata_LE32=2 ['0x7e169c', '0x7e3a60']
  vptrB slot[14] val=0x0065d1f0: text_LE32=0 [] c706_w=0 [] rdata_LE32=3 ['0x7e16a0', '0x7e3a64', '0x7f093c']
  vptrB slot[15] val=0x0065d240: text_LE32=0 [] c706_w=0 [] rdata_LE32=3 ['0x7e16a4', '0x7e3a68', '0x7f0940']
  vptrB slot[16] val=0x0065ca70: text_LE32=0 [] c706_w=0 [] rdata_LE32=3 ['0x7e16a8', '0x7e3a6c', '0x7f0944']
  vptrB slot[18] val=0x004019a0: text_LE32=0 [] c706_w=0 [] rdata_LE32=1 ['0x7e16b0']
  vptrB slot[19] val=0x00401940: text_LE32=0 [] c706_w=0 [] rdata_LE32=4 ['0x7e166c', '0x7e16b4', '0x7e3a30', '0x7f0908']
  vptrB slot[20] val=0x00473fc0: text_LE32=0 [] c706_w=0 [] rdata_LE32=1 ['0x7e16b8']
  vptrB slot[21] val=0x0065d150: text_LE32=0 [] c706_w=0 [] rdata_LE32=4 ['0x7e1674', '0x7e16bc', '0x7e3a38', '0x7f0910']
  vptrB slot[22] val=0x0065d190: text_LE32=0 [] c706_w=0 [] rdata_LE32=4 ['0x7e1678', '0x7e16c0', '0x7e3a3c', '0x7f0914']
  vptrB slot[23] val=0x00473c50: text_LE32=0 [] c706_w=0 [] rdata_LE32=1 ['0x7e16c4']

## 6. 0x7cbe1c 退场函数与全局 atexit 数组关联
- 函数指令数=48，末地址=0x007cbeae
  0x007cbe1c  57                   push edi
  0x007cbe1d  e89f000000           call 0x7cbec1
  0x007cbe22  6a01                 push 1
  0x007cbe24  5f                   pop edi
  0x007cbe25  393d0482b700         cmp dword ptr [0xb78204], edi
  0x007cbe2b  7511                 jne 0x7cbe3e
  0x007cbe2d  ff742408             push dword ptr [esp + 8]
  0x007cbe31  ff15a4117e00         call dword ptr [0x7e11a4]
  0x007cbe37  50                   push eax
  0x007cbe38  ff15b0117e00         call dword ptr [0x7e11b0]
  0x007cbe3e  837c240c00           cmp dword ptr [esp + 0xc], 0
  0x007cbe43  53                   push ebx
  0x007cbe44  8b5c2414             mov ebx, dword ptr [esp + 0x14]
  0x007cbe48  893d0082b700         mov dword ptr [0xb78200], edi
  0x007cbe4e  881dfc81b700         mov byte ptr [0xb781fc], bl
  0x007cbe54  753c                 jne 0x7cbe92
  0x007cbe56  a1c08bb700           mov eax, dword ptr [0xb78bc0]
  0x007cbe5b  85c0                 test eax, eax
  0x007cbe5d  7422                 je 0x7cbe81
  0x007cbe5f  8b0dbc8bb700         mov ecx, dword ptr [0xb78bbc]
  0x007cbe65  56                   push esi
  0x007cbe66  8d71fc               lea esi, [ecx - 4]
  0x007cbe69  3bf0                 cmp esi, eax
  0x007cbe6b  7213                 jb 0x7cbe80
  0x007cbe6d  8b06                 mov eax, dword ptr [esi]
  0x007cbe6f  85c0                 test eax, eax
  0x007cbe71  7402                 je 0x7cbe75
  0x007cbe73  ffd0                 call eax
  0x007cbe75  83ee04               sub esi, 4
  0x007cbe78  3b35c08bb700         cmp esi, dword ptr [0xb78bc0]
  0x007cbe7e  73ed                 jae 0x7cbe6d
  0x007cbe80  5e                   pop esi
  0x007cbe81  68d05d8100           push 0x815dd0
  0x007cbe86  68c05d8100           push 0x815dc0
  0x007cbe8b  e843000000           call 0x7cbed3
  0x007cbe90  59                   pop ecx
  0x007cbe91  59                   pop ecx
  0x007cbe92  68dc5d8100           push 0x815ddc
  0x007cbe97  68d45d8100           push 0x815dd4
  0x007cbe9c  e832000000           call 0x7cbed3
  0x007cbea1  59                   pop ecx
  0x007cbea2  59                   pop ecx
  0x007cbea3  85db                 test ebx, ebx
  0x007cbea5  5b                   pop ebx
  0x007cbea6  7407                 je 0x7cbeaf
  0x007cbea8  e81d000000           call 0x7cbeca
  0x007cbead  5f                   pop edi
  0x007cbeae  c3                   ret 
- 函数体字节范围: 0x7cbe1c..0x7cbeaf (len=147)
- 函数体内 LE32(0x4019a0 [ctor]) 命中: count=0 []
- 函数体内 LE32(0x7e16b0 [vptrA]) 命中: count=0 []
- 函数体内 LE32(0x7e1668 [vptrB]) 命中: count=0 []
- global 0xb78bbc: no raw mapping (可能 .bss)
- global 0xb78bc0: no raw mapping (可能 .bss)
### 6.1 反控：错锚与随机地址写回点
- 错锚 0x7e16b1 consecutive_text_slots=0 (要求 <=2)
- 错锚 0x7e1669 consecutive_text_slots=0 (要求 <=2)
- 随机 .rdata 地址 0x7e1000 的 c706 写回点数量=0 (要求 0)

## 6.2 其他构造子是否复制同序列（候选函数从 push esi 边界起反汇编）
--- 候选 0x4019a0 (共 17 条, 末 0x4019d8) ---
  0x004019a0  56                   push esi
  0x004019a1  8bf1                 mov esi, ecx
  0x004019a3  8d4e58               lea ecx, [esi + 0x58]
  0x004019a6  c706b0167e00         mov dword ptr [esi], 0x7e16b0
  0x004019ac  c7466400000000       mov dword ptr [esi + 0x64], 0
  0x004019b3  e898940300           call 0x43ae50
  0x004019b8  8bce                 mov ecx, esi
  0x004019ba  c70668167e00         mov dword ptr [esi], 0x7e1668
  0x004019c0  e8bb010300           call 0x431b80
  0x004019c5  f644240801           test byte ptr [esp + 8], 1
  0x004019ca  7409                 je 0x4019d5
  0x004019cc  56                   push esi
  0x004019cd  e86b713c00           call 0x7c8b3d
  0x004019d2  83c404               add esp, 4
  0x004019d5  8bc6                 mov eax, esi
  0x004019d7  5e                   pop esi
  0x004019d8  c20400               ret 4
--- 候选 0x401940 (共 2 条, 末 0x401943) ---
  0x00401940  8b4118               mov eax, dword ptr [ecx + 0x18]
  0x00401943  c3                   ret 
--- 候选 0x4739f8 (共 14 条, 末 0x473a27) ---
  0x004739f8  6a00                 push 0
  0x004739fa  6a00                 push 0
  0x004739fc  8d4e58               lea ecx, [esi + 0x58]
  0x004739ff  e8fc72fcff           call 0x43ad00
  0x00473a04  8b442408             mov eax, dword ptr [esp + 8]
  0x00473a08  8bce                 mov ecx, esi
  0x00473a0a  50                   push eax
  0x00473a0b  c7466400000000       mov dword ptr [esi + 0x64], 0
  0x00473a12  c706b0167e00         mov dword ptr [esi], 0x7e16b0
  0x00473a18  c7466800000000       mov dword ptr [esi + 0x68], 0
  0x00473a1f  e8ec730000           call 0x47ae10
  0x00473a24  8bc6                 mov eax, esi
  0x00473a26  5e                   pop esi
  0x00473a27  c20400               ret 4
--- 候选 0x535a70 (共 11 条, 末 0x535a96) ---
  0x00535a70  56                   push esi
  0x00535a71  8bf1                 mov esi, ecx
  0x00535a73  8d4e58               lea ecx, [esi + 0x58]
  0x00535a76  c706b0167e00         mov dword ptr [esi], 0x7e16b0
  0x00535a7c  c7466400000000       mov dword ptr [esi + 0x64], 0
  0x00535a83  e8c853f0ff           call 0x43ae50
  0x00535a88  8bce                 mov ecx, esi
  0x00535a8a  c70668167e00         mov dword ptr [esi], 0x7e1668
  0x00535a90  e8ebc0efff           call 0x431b80
  0x00535a95  5e                   pop esi
  0x00535a96  c3                   ret 
--- 候选 0x759510 (共 13 条, 末 0x75953e) ---
  0x00759510  56                   push esi
  0x00759511  8bf1                 mov esi, ecx
  0x00759513  e848eefeff           call 0x748360
  0x00759518  83c604               add esi, 4
  0x0075951b  8d4e58               lea ecx, [esi + 0x58]
  0x0075951e  c706b0167e00         mov dword ptr [esi], 0x7e16b0
  0x00759524  c7466400000000       mov dword ptr [esi + 0x64], 0
  0x0075952b  e82019ceff           call 0x43ae50
  0x00759530  8bce                 mov ecx, esi
  0x00759532  c70668167e00         mov dword ptr [esi], 0x7e1668
  0x00759538  e84386cdff           call 0x431b80
  0x0075953d  5e                   pop esi
  0x0075953e  c3                   ret 
--- 候选 0x47a9d0 (共 12 条, 末 0x47a9f1) ---
  0x0047a9d0  56                   push esi
  0x0047a9d1  8bf1                 mov esi, ecx
  0x0047a9d3  e84871fbff           call 0x431b20
  0x0047a9d8  8b442408             mov eax, dword ptr [esp + 8]
  0x0047a9dc  8bce                 mov ecx, esi
  0x0047a9de  50                   push eax
  0x0047a9df  c6465400             mov byte ptr [esi + 0x54], 0
  0x0047a9e3  c70668167e00         mov dword ptr [esi], 0x7e1668
  0x0047a9e9  e822040000           call 0x47ae10
  0x0047a9ee  8bc6                 mov eax, esi
  0x0047a9f0  5e                   pop esi
  0x0047a9f1  c20400               ret 4
--- 候选 0x47aa10 (共 8 条, 末 0x47aa26) ---
  0x0047aa10  c70668167e00         mov dword ptr [esi], 0x7e1668
  0x0047aa16  e825aa3300           call 0x7b5440
  0x0047aa1b  50                   push eax
  0x0047aa1c  8bce                 mov ecx, esi
  0x0047aa1e  e8ed030000           call 0x47ae10
  0x0047aa23  8bc6                 mov eax, esi
  0x0047aa25  5e                   pop esi
  0x0047aa26  c20400               ret 4
--- 候选 0x47aa30 (共 8 条, 末 0x47aa45) ---
  0x0047aa30  56                   push esi
  0x0047aa31  8bf1                 mov esi, ecx
  0x0047aa33  e8e870fbff           call 0x431b20
  0x0047aa38  c6465400             mov byte ptr [esi + 0x54], 0
  0x0047aa3c  c70668167e00         mov dword ptr [esi], 0x7e1668
  0x0047aa42  8bc6                 mov eax, esi
  0x0047aa44  5e                   pop esi
  0x0047aa45  c3                   ret 

## 7. 裁定与结论
- H1（“同一对象建立双 vptr/多重继承” + 其他构造子复制同序列，类模板式构造）：排除“双 vptr”核心，序列复用部分成立。已证实 0x4019a0 在同一对象槽 [esi] 上先后写 0x7e16b0 与 0x7e1668，中间仅 0x[esi+0x64]=0、call 0x43ae50、mov ecx,esi；esi 全程未变，第二次写的仍是同一槽。全 .text 以 c706 立即数写回核验：vptrA 6 处（0x4019a6、0x473a12、0x473a4f、0x473a9b、0x535a76、0x75951e），vptrB 7 处（0x401953、0x4019ba、0x47a9e3、0x47aa10、0x47aa3c、0x535a8a、0x759532），均为 c706b0167e00 / c70668167e00、size=6 且 verified=True。0x535a70...0x535a96 是与 0x4019a0 高度相似的双写构造（同样 lea ecx,[esi+0x58]、mov [esi+0x64],0、call 0x43ae50、mov ecx,esi、写 0x7e1668、call 0x431b80），差别是末尾 ret 无 4 且无 atexit 判定。但 0x7e1668 槽表本身不是第二 vptr：其 0..16 槽为有效 .text 函数，17 号槽 = 0x007fa590（.rdata 尾/非 .text），终止 dword 非 0；且 slot[1]=0x401940 与 vptrA slot[1] 相同，slot[3]/[4]=0x65d150/0x65d190 也与 vptrA 相同，显示其为同源派生的另一张虚表，而非同一对象并存的两张 vptr。因此“同一对象双 vptr/多重继承”证据不成立，类模板式构造只在构造序列层面得到支持。
- H2（第二次写 0x7e1668 是对同一槽的覆盖）：成立；“0x7e16b0 构造后不再可达”分支被反证。反汇编证明 0x4019ba 处 c70668167e00 覆盖同一 [esi]，ret 前没有再写回 0x7e16b0，故该构造函数最终槽值为 0x7e1668。但 0x7e16b0 仍被全 .text 中 5 个其他 c706 写点、207 个 LE32 出现，以及 0x7e1668 自身 slot[18]=0x4019a0（其 vtable[0] 指回该 ctor）引用；“不再可达”断言被反证。
- H3（静态证据不足）：排除作为最终裁定。关键判据均可由静态字节级证据回答：对象指针未变、最终 vptr、全节写点、槽表结构、与退场函数无直接引用均已取得。仍缺运行期类型信息以最终确认对象布局，但不影响上述静态裁定。

### 7.1 与退场函数的关联裁定
- 反汇编 0x7cbe1c..0x7cbeae 共 48 条，函数体字节范围 0x7cbe1c..0x7cbeaf（len=147）。函数内 0x7cbe56 mov eax,[0xb78bc0]、0x7cbe5f mov ecx,[0xb78bbc]、0x7cbe6d mov eax,[esi]、0x7cbe73 call eax 构成逐项调用全局数组的退场循环；0xb78bbc/0xb78bc0 落在未初始化数据（无文件 raw 映射，.bss），静态二进制中无元素值。
- 对函数体 147 字节搜索 LE32(0x4019a0/0x7e16b0/0x7e1668) 均为 0 命中；仅 0x7cbe81/0x7cbe86/0x7cbe92/0x7cbe97 push 的 0x815dd0/0x815dc0/0x815ddc/0x815dd4 为 .data 字符串常量。故：无静态字节级直接关联，退场数组是否间接持有该对象无法从文件确认。

### 7.2 必交字段摘要
- exe sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476（匹配）
- .text VA=0x401000 raw=0x1000 size=0x3df38d sha256=c0368a179f6e1a0f85bf94ebeb3a3e62efc8b1a2000abe164e5e1c61714eb738
- .rdata VA=0x7e1000 raw=0x3e1000 size=0x30074 sha256=efce5b84ebf6fbb2dce20c3a065b35c5681e41fdd5185b10fcde17d21974d2d7
- 逐指令反汇编：见第 2 节（17 条，0x4019a0..0x4019d8 ret 4）
- 两次写回之间对象指针变化：无（仅 mov ecx,esi 改 ecx；esi 不变）
- 最终 vptr：0x7e1668
- 全节写点：见第 4 节（vptrA 6 处、vptrB 7 处，均 detail verified=True）
- 0x7e1668 槽结构：见第 5 节（17 个连续 .text 槽，slot17=0x007fa590 终止，错锚 +1 为 0）
- 关联裁定：无直接静态关联（见 7.1）
- 仍缺证据：0xb78bbc/0xb78bc0 数组运行时内容、0x43ae50/0x431b80 子调用的语义（是否读 [esi] 旧 vptr）、0x7cbe1c 是否由 CRT atexit 注册及注册点——均需动态或额外符号证据，本次静态不推断。

