## 0. 取证口径与环境

- EXE：`/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe`
- sha256 实测：`73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`；期望：`73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`；匹配：`True`
- pefile 2024.8.26 / capstone 5.0.7 / CS_MODE_32（静态，不启动 gamemd.exe）
- 调用点定义：字节 `E8 rel32`，image base + 指令VA + 5 + signed(rel32) == 0x431b80；错锚 0x431b7f 独立复算计数。

### 0.1 段表（pefile 实测）

| 段名 | VirtualAddress | VirtualSize | RawSize | raw_ptr | chars |
|---|---:|---:|---:|---:|---:|
| .text | 0x00001000 | 0x3df38d | 0x3e0000 | 0x1000 | 0x60000020 |
| .rdata | 0x003e1000 | 0x30074 | 0x31000 | 0x3e1000 | 0x40000040 |
| .data | 0x00412000 | 0x367be4 | 0x6c000 | 0x412000 | 0xc0000040 |
| .rsrc | 0x0077a000 | 0x18128 | 0x19000 | 0x47e000 | 0x40000040 |
| .detour | 0x00793000 | 0x2718 | 0x3000 | 0x497000 | 0xc0000040 |

- .text: VA 0x00401000..0x007e038d, rawsz=0x3df38d (4060045 bytes)

## 1. 正反控：严格 E8 rel32 调用点

- 正控：目标 **0x00431b80** 的严格 E8 rel32 调用点数 = **251** (期望 251)
- 反控：目标 **0x00431b7f** 的严格 E8 rel32 调用点数 = **0** (期望 0)
- E8 错锚控制：若把 rel32 目标改为 **0x00431b81**（+1 错锚），命中数 = **0**；“不应得到 251” → `True`
- 是否恰好 251：`True`；错锚是否 0：`True`

### 1.1 251 个调用点完整 VA 列表

  0x004014cc  0x00401567  0x00401959  0x004019c0  0x00406c87  0x00428d87
  0x00428dcd  0x0045f120  0x0045f14a  0x0045fc43  0x0045fca8  0x0045fe0c
  0x0045fe3d  0x00465a39  0x00465ad9  0x00473ee8  0x00473fa5  0x0047955e
  0x00479623  0x0049c07b  0x0049c0b1  0x0049c53e  0x0049c58c  0x0049ca96
  0x0049cacc  0x0049d1d9  0x0049d37d  0x0049d447  0x0049d66a  0x0049db5c
  0x0049e39a  0x004a3959  0x004a3a00  0x004b6cef  0x004b9684  0x004c493f
  0x004c91a4  0x004f1bcb  0x004f1c8e  0x004f1e1a  0x004f1eaf  0x004f302b
  0x004f3058  0x004f37ef  0x0052cc99  0x0052cd5a  0x0052cf0b  0x0052cffe
  0x0052d091  0x0052d2ae  0x0052d2db  0x0052d3a5  0x0052d3d2  0x0052d3ff
  0x005304a7  0x00530628  0x005306b1  0x0053073a  0x00530a7c  0x00530b14
  0x00530bb1  0x00530c3a  0x00530ca8  0x005311c6  0x00531231  0x00531663
  0x005317bd  0x00531839  0x00531872  0x00531898  0x00533ee0  0x00533f2d
  0x00535138  0x005351d6  0x005352ae  0x00535374  0x005353bb  0x00535a90
  0x00537d66  0x00537dbb  0x00538caf  0x00538d28  0x00538fba  0x00539032
  0x00546709  0x0054681b  0x005468cb  0x005469af  0x00546cf1  0x00546d1e
  0x00546d4b  0x00546d78  0x005470f9  0x00559316  0x0055965a  0x0055ced9
  0x005962df  0x005979e3  0x00597ce1  0x00597d24  0x00597f20  0x00597f64
  0x005b3e78  0x005b4189  0x005b4251  0x005b8bbd  0x005b9ebb  0x005ba956
  0x005bfb4f  0x005c070b  0x005c0777  0x005c13bc  0x005c1455  0x005cb5ec
  0x005cb6a8  0x005ccc04  0x005cce19  0x005ce617  0x005ce788  0x005cf0c7
  0x005cf3c9  0x005cf5d8  0x005d3062  0x005d30a9  0x005d5c78  0x005d6880
  0x005d7cbb  0x005e53c9  0x005e661a  0x005e66bc  0x005e7887  0x005e7c73
  0x005e7e64  0x005e7e9c  0x005f7cd3  0x005f7cf1  0x005f7d7b  0x005f7d99
  0x005f7e65  0x005f7fb1  0x005f7fcf  0x005f804d  0x005f806b  0x005f826b
  0x005f8455  0x005f847b  0x005f8615  0x005f8819  0x005f883f  0x005f8a35
  0x005f8a5b  0x005f8ccb  0x005f8e8d  0x005f8ff7  0x005f9025  0x005f9052
  0x005fb038  0x005fba6f  0x005feee5  0x00641e9b  0x00641ed0  0x0064202c
  0x0064210c  0x0065f6f6  0x00668bd6  0x00679d71  0x00679e80  0x00679f37
  0x00683ce9  0x006867fb  0x00686873  0x006875d6  0x00687909  0x00687cb9
  0x00687d6c  0x00687db9  0x0068eb7e  0x00690795  0x00690aae  0x00690b7e
  0x006947d7  0x00694af5  0x006951cf  0x006953ea  0x0069543d  0x006954ab
  0x00697a4d  0x00698c99  0x0069996b  0x0069a1d2  0x0069a95e  0x0069e0e9
  0x0069e4e9  0x0069e6f3  0x0069e729  0x0069e799  0x006b5526  0x006b9d88
  0x006ba102  0x006c9c06  0x006c9c4b  0x0071dd5e  0x0072091d  0x0072af02
  0x007347fc  0x00734942  0x00734cd4  0x00734d10  0x0074b602  0x00759538
  0x00764afb  0x00764b17  0x00764f16  0x007650f1  0x007651a6  0x007652a2
  0x00765361  0x007654f1  0x00765566  0x007655f2  0x00768f1a  0x00769118
  0x0076c6be  0x0076d75d  0x0076fc40  0x0076fd00  0x00778485  0x007789e7
  0x00778aaa  0x00778b8e  0x00778f1a  0x00779761  0x00779817  0x00779931
  0x00779971  0x00779a27  0x00779b41  0x00779c7e  0x00779dbf  0x00779efe
  0x0077a03f  0x0077a47f  0x007883a4  0x007af9eb  0x007afca0  0x007afd0d
  0x007afd7a  0x007afea9  0x007b04ef  0x007b0538  0x007b0581

## 2. 每调用点前 0x40 内 ecx 最后一次定义

- 口径：对每个调用点 VA，线性反汇编 `[VA-0x40, VA)`，取 **最后一个写 ecx** 的指令（显式目标或 `regs_write` 含 ecx）。
- 分类：`LEA_STACK / MOV_REG / MOV_MEM / MOV_GLOBAL / MOV_IMM / POP / CALLRET / NONE / OTHER`。
- `MOV_MEM` 若基址为 `eip` 且 disp 指向全局 VA，改判 `MOV_GLOBAL`；`MOV_REG/MOV_MEM` 追一层基址（回溯同一窗口内最近一次写该源寄存器）。`test/cmp` 等只读指令不计入 ecx 定义。
- push 数口径：仅统计最后一次 ecx 定义之后到 call 之前的 push，避免把前序调用的 push 误算进来。

### 2.1 分类计数汇总

| 分类 | 数量 | 占比 |
|---|---:|---:|
| LEA_STACK | 229 | 91.2% |
| NONE | 18 | 7.2% |
| MOV_REG | 4 | 1.6% |
| **合计** | **251** | 100% |

### 2.2 逐调用点明细（251 行）

| # | call VA | ecx 最后定义 VA | hex | 助记符/操作数 | 分类 | 一层追链 | push数 | 最浅esp disp |
|---:|---|---|---|---|---|---|---:|---:|
| 1 | 0x004014cc | 0x004014c0 | 8d4c2420 | lea ecx,[esp+0x20] | LEA_STACK | - | 0 | 0x20 |
| 2 | 0x00401567 | 0x0040155b | 8d4c2420 | lea ecx,[esp+0x20] | LEA_STACK | - | 0 | 0x20 |
| 3 | 0x00401959 | - | - | - | NONE | - | 2 | - |
| 4 | 0x004019c0 | 0x004019b8 | 8bce | mov ecx,esi | MOV_REG | esi ← 窗口内无定义 | 0 | - |
| 5 | 0x00406c87 | 0x00406c7b | 8d4c242c | lea ecx,[esp+0x2c] | LEA_STACK | - | 0 | 0x2c |
| 6 | 0x00428d87 | 0x00428d7b | 8d4c2470 | lea ecx,[esp+0x70] | LEA_STACK | - | 0 | 0x70 |
| 7 | 0x00428dcd | 0x00428dc1 | 8d4c2404 | lea ecx,[esp+0x4] | LEA_STACK | - | 0 | 0x4 |
| 8 | 0x0045f120 | 0x0045f114 | 8d4c2474 | lea ecx,[esp+0x74] | LEA_STACK | - | 0 | 0x74 |
| 9 | 0x0045f14a | 0x0045f13e | 8d4c2408 | lea ecx,[esp+0x8] | LEA_STACK | - | 0 | 0x8 |
| 10 | 0x0045fc43 | 0x0045fc3b | 8d4c2410 | lea ecx,[esp+0x10] | LEA_STACK | - | 0 | 0x10 |
| 11 | 0x0045fca8 | 0x0045fca0 | 8d4c247c | lea ecx,[esp+0x7c] | LEA_STACK | - | 0 | 0x7c |
| 12 | 0x0045fe0c | 0x0045fe04 | 8d4c2410 | lea ecx,[esp+0x10] | LEA_STACK | - | 0 | 0x10 |
| 13 | 0x0045fe3d | 0x0045fe2f | 8d8c24e8000000 | lea ecx,[esp+0xe8] | LEA_STACK | - | 0 | 0xe8 |
| 14 | 0x00465a39 | 0x00465a2d | 8d4c240c | lea ecx,[esp+0xc] | LEA_STACK | - | 0 | 0xc |
| 15 | 0x00465ad9 | 0x00465acd | 8d4c2478 | lea ecx,[esp+0x78] | LEA_STACK | - | 0 | 0x78 |
| 16 | 0x00473ee8 | 0x00473edc | 8d4c2410 | lea ecx,[esp+0x10] | LEA_STACK | - | 0 | 0x10 |
| 17 | 0x00473fa5 | 0x00473f99 | 8d4c2414 | lea ecx,[esp+0x14] | LEA_STACK | - | 0 | 0x14 |
| 18 | 0x0047955e | 0x00479556 | 8d4c2450 | lea ecx,[esp+0x50] | LEA_STACK | - | 0 | 0x50 |
| 19 | 0x00479623 | 0x0047961b | 8d4c2450 | lea ecx,[esp+0x50] | LEA_STACK | - | 0 | 0x50 |
| 20 | 0x0049c07b | 0x0049c073 | 8d4c2468 | lea ecx,[esp+0x68] | LEA_STACK | - | 0 | 0x68 |
| 21 | 0x0049c0b1 | 0x0049c0a3 | 8d8c24d4000000 | lea ecx,[esp+0xd4] | LEA_STACK | - | 0 | 0xd4 |
| 22 | 0x0049c53e | - | - | - | NONE | - | 0 | - |
| 23 | 0x0049c58c | 0x0049c57a | 8d8c24cc000000 | lea ecx,[esp+0xcc] | LEA_STACK | - | 0 | 0xcc |
| 24 | 0x0049ca96 | 0x0049ca88 | 8d8c24d0000000 | lea ecx,[esp+0xd0] | LEA_STACK | - | 0 | 0xd0 |
| 25 | 0x0049cacc | 0x0049cabe | 8d8c243c010000 | lea ecx,[esp+0x13c] | LEA_STACK | - | 0 | 0x13c |
| 26 | 0x0049d1d9 | 0x0049d1cd | 8d4c240c | lea ecx,[esp+0xc] | LEA_STACK | - | 0 | 0xc |
| 27 | 0x0049d37d | 0x0049d371 | 8d4c2410 | lea ecx,[esp+0x10] | LEA_STACK | - | 0 | 0x10 |
| 28 | 0x0049d447 | 0x0049d43b | 8d4c240c | lea ecx,[esp+0xc] | LEA_STACK | - | 0 | 0xc |
| 29 | 0x0049d66a | 0x0049d65e | 8d4c240c | lea ecx,[esp+0xc] | LEA_STACK | - | 0 | 0xc |
| 30 | 0x0049db5c | 0x0049db50 | 8d4c2450 | lea ecx,[esp+0x50] | LEA_STACK | - | 0 | 0x50 |
| 31 | 0x0049e39a | 0x0049e38e | 8d4c2458 | lea ecx,[esp+0x58] | LEA_STACK | - | 0 | 0x58 |
| 32 | 0x004a3959 | 0x004a394d | 8d4c240c | lea ecx,[esp+0xc] | LEA_STACK | - | 0 | 0xc |
| 33 | 0x004a3a00 | 0x004a39f4 | 8d4c240c | lea ecx,[esp+0xc] | LEA_STACK | - | 0 | 0xc |
| 34 | 0x004b6cef | 0x004b6ce1 | 8d8c24a8020000 | lea ecx,[esp+0x2a8] | LEA_STACK | - | 0 | 0x2a8 |
| 35 | 0x004b9684 | 0x004b9672 | 8d8c2414030000 | lea ecx,[esp+0x314] | LEA_STACK | - | 0 | 0x314 |
| 36 | 0x004c493f | 0x004c492d | 8d8c24a0000000 | lea ecx,[esp+0xa0] | LEA_STACK | - | 0 | 0xa0 |
| 37 | 0x004c91a4 | 0x004c9198 | 8d4c2404 | lea ecx,[esp+0x4] | LEA_STACK | - | 0 | 0x4 |
| 38 | 0x004f1bcb | 0x004f1bbf | 8d4c2448 | lea ecx,[esp+0x48] | LEA_STACK | - | 0 | 0x48 |
| 39 | 0x004f1c8e | 0x004f1c82 | 8d4c2448 | lea ecx,[esp+0x48] | LEA_STACK | - | 0 | 0x48 |
| 40 | 0x004f1e1a | 0x004f1e0e | 8d4c2454 | lea ecx,[esp+0x54] | LEA_STACK | - | 0 | 0x54 |
| 41 | 0x004f1eaf | 0x004f1ea3 | 8d4c2454 | lea ecx,[esp+0x54] | LEA_STACK | - | 0 | 0x54 |
| 42 | 0x004f302b | 0x004f3023 | 8d4c2414 | lea ecx,[esp+0x14] | LEA_STACK | - | 0 | 0x14 |
| 43 | 0x004f3058 | - | - | - | NONE | - | 0 | - |
| 44 | 0x004f37ef | 0x004f37e3 | 8d4c240c | lea ecx,[esp+0xc] | LEA_STACK | - | 0 | 0xc |
| 45 | 0x0052cc99 | 0x0052cc8d | 8d4c2418 | lea ecx,[esp+0x18] | LEA_STACK | - | 0 | 0x18 |
| 46 | 0x0052cd5a | 0x0052cd4e | 8d4c2414 | lea ecx,[esp+0x14] | LEA_STACK | - | 0 | 0x14 |
| 47 | 0x0052cf0b | 0x0052ceff | 8d4c242c | lea ecx,[esp+0x2c] | LEA_STACK | - | 0 | 0x2c |
| 48 | 0x0052cffe | 0x0052cff6 | 8d4c242c | lea ecx,[esp+0x2c] | LEA_STACK | - | 0 | 0x2c |
| 49 | 0x0052d091 | 0x0052d083 | 8d8c2498000000 | lea ecx,[esp+0x98] | LEA_STACK | - | 0 | 0x98 |
| 50 | 0x0052d2ae | 0x0052d2a0 | 8d8c2404010000 | lea ecx,[esp+0x104] | LEA_STACK | - | 0 | 0x104 |
| 51 | 0x0052d2db | 0x0052d2cd | 8d8c2498000000 | lea ecx,[esp+0x98] | LEA_STACK | - | 0 | 0x98 |
| 52 | 0x0052d3a5 | 0x0052d397 | 8d8c2470010000 | lea ecx,[esp+0x170] | LEA_STACK | - | 0 | 0x170 |
| 53 | 0x0052d3d2 | 0x0052d3c4 | 8d8c2404010000 | lea ecx,[esp+0x104] | LEA_STACK | - | 0 | 0x104 |
| 54 | 0x0052d3ff | 0x0052d3f1 | 8d8c2498000000 | lea ecx,[esp+0x98] | LEA_STACK | - | 0 | 0x98 |
| 55 | 0x005304a7 | 0x0053049f | 8d4c2410 | lea ecx,[esp+0x10] | LEA_STACK | - | 0 | 0x10 |
| 56 | 0x00530628 | 0x00530620 | 8d4c2410 | lea ecx,[esp+0x10] | LEA_STACK | - | 0 | 0x10 |
| 57 | 0x005306b1 | 0x005306a9 | 8d4c2410 | lea ecx,[esp+0x10] | LEA_STACK | - | 0 | 0x10 |
| 58 | 0x0053073a | 0x00530732 | 8d4c2410 | lea ecx,[esp+0x10] | LEA_STACK | - | 0 | 0x10 |
| 59 | 0x00530a7c | 0x00530a70 | 8d4c2410 | lea ecx,[esp+0x10] | LEA_STACK | - | 0 | 0x10 |
| 60 | 0x00530b14 | 0x00530b08 | 8d4c2410 | lea ecx,[esp+0x10] | LEA_STACK | - | 0 | 0x10 |
| 61 | 0x00530bb1 | 0x00530ba9 | 8d4c2410 | lea ecx,[esp+0x10] | LEA_STACK | - | 0 | 0x10 |
| 62 | 0x00530c3a | 0x00530c32 | 8d4c2410 | lea ecx,[esp+0x10] | LEA_STACK | - | 0 | 0x10 |
| 63 | 0x00530ca8 | 0x00530ca0 | 8d4c2410 | lea ecx,[esp+0x10] | LEA_STACK | - | 0 | 0x10 |
| 64 | 0x005311c6 | 0x005311be | 8d4c2410 | lea ecx,[esp+0x10] | LEA_STACK | - | 0 | 0x10 |
| 65 | 0x00531231 | 0x00531229 | 8d4c2410 | lea ecx,[esp+0x10] | LEA_STACK | - | 0 | 0x10 |
| 66 | 0x00531663 | 0x00531657 | 8d4c243c | lea ecx,[esp+0x3c] | LEA_STACK | - | 0 | 0x3c |
| 67 | 0x005317bd | 0x005317b1 | 8d4c2404 | lea ecx,[esp+0x4] | LEA_STACK | - | 0 | 0x4 |
| 68 | 0x00531839 | 0x0053182d | 8d4c2470 | lea ecx,[esp+0x70] | LEA_STACK | - | 0 | 0x70 |
| 69 | 0x00531872 | - | - | - | NONE | - | 1 | - |
| 70 | 0x00531898 | 0x0053188c | 8d4c2404 | lea ecx,[esp+0x4] | LEA_STACK | - | 0 | 0x4 |
| 71 | 0x00533ee0 | 0x00533ed4 | 8d4c2468 | lea ecx,[esp+0x68] | LEA_STACK | - | 0 | 0x68 |
| 72 | 0x00533f2d | - | - | - | NONE | - | 1 | - |
| 73 | 0x00535138 | 0x00535130 | 8d4c2454 | lea ecx,[esp+0x54] | LEA_STACK | - | 0 | 0x54 |
| 74 | 0x005351d6 | 0x005351ce | 8d4c2454 | lea ecx,[esp+0x54] | LEA_STACK | - | 0 | 0x54 |
| 75 | 0x005352ae | 0x005352a6 | 8d4c2454 | lea ecx,[esp+0x54] | LEA_STACK | - | 0 | 0x54 |
| 76 | 0x00535374 | 0x00535366 | 8d8c24c0000000 | lea ecx,[esp+0xc0] | LEA_STACK | - | 0 | 0xc0 |
| 77 | 0x005353bb | 0x005353ad | 8d8c24c0000000 | lea ecx,[esp+0xc0] | LEA_STACK | - | 0 | 0xc0 |
| 78 | 0x00535a90 | 0x00535a88 | 8bce | mov ecx,esi | MOV_REG | esi ← 窗口内无定义 | 0 | - |
| 79 | 0x00537d66 | 0x00537d54 | 8d8c24b8000000 | lea ecx,[esp+0xb8] | LEA_STACK | - | 0 | 0xb8 |
| 80 | 0x00537dbb | 0x00537daf | 8d4c244c | lea ecx,[esp+0x4c] | LEA_STACK | - | 0 | 0x4c |
| 81 | 0x00538caf | 0x00538ca3 | 8d4c2400 | lea ecx,[esp+0x0] | LEA_STACK | - | 0 | 0x0 |
| 82 | 0x00538d28 | 0x00538d1c | 8d4c2400 | lea ecx,[esp+0x0] | LEA_STACK | - | 0 | 0x0 |
| 83 | 0x00538fba | 0x00538fb2 | 8d4c2418 | lea ecx,[esp+0x18] | LEA_STACK | - | 0 | 0x18 |
| 84 | 0x00539032 | 0x0053902a | 8d4c2418 | lea ecx,[esp+0x18] | LEA_STACK | - | 0 | 0x18 |
| 85 | 0x00546709 | 0x005466fb | 8d8c246c050000 | lea ecx,[esp+0x56c] | LEA_STACK | - | 0 | 0x56c |
| 86 | 0x0054681b | 0x0054680d | 8d8c24d8050000 | lea ecx,[esp+0x5d8] | LEA_STACK | - | 0 | 0x5d8 |
| 87 | 0x005468cb | 0x005468bd | 8d8c2494040000 | lea ecx,[esp+0x494] | LEA_STACK | - | 0 | 0x494 |
| 88 | 0x005469af | 0x005469a1 | 8d8c2444060000 | lea ecx,[esp+0x644] | LEA_STACK | - | 0 | 0x644 |
| 89 | 0x00546cf1 | 0x00546ce3 | 8d8c2400050000 | lea ecx,[esp+0x500] | LEA_STACK | - | 0 | 0x500 |
| 90 | 0x00546d1e | 0x00546d10 | 8d8c24a8030000 | lea ecx,[esp+0x3a8] | LEA_STACK | - | 0 | 0x3a8 |
| 91 | 0x00546d4b | 0x00546d3d | 8d8c2414020000 | lea ecx,[esp+0x214] | LEA_STACK | - | 0 | 0x214 |
| 92 | 0x00546d78 | 0x00546d6a | 8d8c243c030000 | lea ecx,[esp+0x33c] | LEA_STACK | - | 0 | 0x33c |
| 93 | 0x005470f9 | 0x005470ed | 8d4c240c | lea ecx,[esp+0xc] | LEA_STACK | - | 0 | 0xc |
| 94 | 0x00559316 | 0x0055930a | 8d4c2438 | lea ecx,[esp+0x38] | LEA_STACK | - | 0 | 0x38 |
| 95 | 0x0055965a | 0x0055964e | 8d4c2408 | lea ecx,[esp+0x8] | LEA_STACK | - | 0 | 0x8 |
| 96 | 0x0055ced9 | 0x0055cecb | 8d8c2484000000 | lea ecx,[esp+0x84] | LEA_STACK | - | 0 | 0x84 |
| 97 | 0x005962df | 0x005962d3 | 8d4c2444 | lea ecx,[esp+0x44] | LEA_STACK | - | 0 | 0x44 |
| 98 | 0x005979e3 | 0x005979d7 | 8d4c2450 | lea ecx,[esp+0x50] | LEA_STACK | - | 0 | 0x50 |
| 99 | 0x00597ce1 | 0x00597cd5 | 8d4c244c | lea ecx,[esp+0x4c] | LEA_STACK | - | 0 | 0x4c |
| 100 | 0x00597d24 | 0x00597d18 | 8d4c244c | lea ecx,[esp+0x4c] | LEA_STACK | - | 0 | 0x4c |
| 101 | 0x00597f20 | 0x00597f14 | 8d4c2450 | lea ecx,[esp+0x50] | LEA_STACK | - | 0 | 0x50 |
| 102 | 0x00597f64 | 0x00597f58 | 8d4c244c | lea ecx,[esp+0x4c] | LEA_STACK | - | 0 | 0x4c |
| 103 | 0x005b3e78 | 0x005b3e6c | 8d4c2438 | lea ecx,[esp+0x38] | LEA_STACK | - | 0 | 0x38 |
| 104 | 0x005b4189 | 0x005b417d | 8d4c2420 | lea ecx,[esp+0x20] | LEA_STACK | - | 0 | 0x20 |
| 105 | 0x005b4251 | 0x005b4245 | 8d4c2420 | lea ecx,[esp+0x20] | LEA_STACK | - | 0 | 0x20 |
| 106 | 0x005b8bbd | 0x005b8bb1 | 8d4c2418 | lea ecx,[esp+0x18] | LEA_STACK | - | 0 | 0x18 |
| 107 | 0x005b9ebb | 0x005b9eaf | 8d4c2410 | lea ecx,[esp+0x10] | LEA_STACK | - | 0 | 0x10 |
| 108 | 0x005ba956 | 0x005ba944 | 8d8c2404010000 | lea ecx,[esp+0x104] | LEA_STACK | - | 0 | 0x104 |
| 109 | 0x005bfb4f | 0x005bfb43 | 8d4c2444 | lea ecx,[esp+0x44] | LEA_STACK | - | 0 | 0x44 |
| 110 | 0x005c070b | 0x005c06ff | 8d4c2414 | lea ecx,[esp+0x14] | LEA_STACK | - | 0 | 0x14 |
| 111 | 0x005c0777 | 0x005c076b | 8d4c2414 | lea ecx,[esp+0x14] | LEA_STACK | - | 0 | 0x14 |
| 112 | 0x005c13bc | 0x005c13b0 | 8d4c2444 | lea ecx,[esp+0x44] | LEA_STACK | - | 0 | 0x44 |
| 113 | 0x005c1455 | 0x005c1449 | 8d4c244c | lea ecx,[esp+0x4c] | LEA_STACK | - | 0 | 0x4c |
| 114 | 0x005cb5ec | 0x005cb5e0 | 8d4c2408 | lea ecx,[esp+0x8] | LEA_STACK | - | 0 | 0x8 |
| 115 | 0x005cb6a8 | 0x005cb69c | 8d4c2408 | lea ecx,[esp+0x8] | LEA_STACK | - | 0 | 0x8 |
| 116 | 0x005ccc04 | 0x005ccbf8 | 8d4c2410 | lea ecx,[esp+0x10] | LEA_STACK | - | 0 | 0x10 |
| 117 | 0x005cce19 | 0x005cce0d | 8d4c2410 | lea ecx,[esp+0x10] | LEA_STACK | - | 0 | 0x10 |
| 118 | 0x005ce617 | 0x005ce60b | 8d4c2428 | lea ecx,[esp+0x28] | LEA_STACK | - | 0 | 0x28 |
| 119 | 0x005ce788 | 0x005ce77c | 8d4c2428 | lea ecx,[esp+0x28] | LEA_STACK | - | 0 | 0x28 |
| 120 | 0x005cf0c7 | 0x005cf0bb | 8d4c2468 | lea ecx,[esp+0x68] | LEA_STACK | - | 0 | 0x68 |
| 121 | 0x005cf3c9 | 0x005cf3bd | 8d4c2468 | lea ecx,[esp+0x68] | LEA_STACK | - | 0 | 0x68 |
| 122 | 0x005cf5d8 | 0x005cf5cc | 8d4c2468 | lea ecx,[esp+0x68] | LEA_STACK | - | 0 | 0x68 |
| 123 | 0x005d3062 | 0x005d3056 | 8d4c240c | lea ecx,[esp+0xc] | LEA_STACK | - | 0 | 0xc |
| 124 | 0x005d30a9 | 0x005d309d | 8d4c240c | lea ecx,[esp+0xc] | LEA_STACK | - | 0 | 0xc |
| 125 | 0x005d5c78 | 0x005d5c6c | 8d4c2410 | lea ecx,[esp+0x10] | LEA_STACK | - | 0 | 0x10 |
| 126 | 0x005d6880 | 0x005d6874 | 8d4c240c | lea ecx,[esp+0xc] | LEA_STACK | - | 0 | 0xc |
| 127 | 0x005d7cbb | - | - | - | NONE | - | 0 | - |
| 128 | 0x005e53c9 | 0x005e53b7 | 8d8c24fc000000 | lea ecx,[esp+0xfc] | LEA_STACK | - | 0 | 0xfc |
| 129 | 0x005e661a | 0x005e660e | 8d4c244c | lea ecx,[esp+0x4c] | LEA_STACK | - | 0 | 0x4c |
| 130 | 0x005e66bc | 0x005e66b0 | 8d4c244c | lea ecx,[esp+0x4c] | LEA_STACK | - | 0 | 0x4c |
| 131 | 0x005e7887 | 0x005e787b | 8d4c2440 | lea ecx,[esp+0x40] | LEA_STACK | - | 0 | 0x40 |
| 132 | 0x005e7c73 | 0x005e7c67 | 8d4c2414 | lea ecx,[esp+0x14] | LEA_STACK | - | 0 | 0x14 |
| 133 | 0x005e7e64 | 0x005e7e5c | 8d4c2418 | lea ecx,[esp+0x18] | LEA_STACK | - | 0 | 0x18 |
| 134 | 0x005e7e9c | 0x005e7e94 | 8d4c2418 | lea ecx,[esp+0x18] | LEA_STACK | - | 0 | 0x18 |
| 135 | 0x005f7cd3 | - | - | - | NONE | - | 0 | - |
| 136 | 0x005f7cf1 | 0x005f7ce9 | 8d4c2414 | lea ecx,[esp+0x14] | LEA_STACK | - | 0 | 0x14 |
| 137 | 0x005f7d7b | 0x005f7d6d | 8d8c2480000000 | lea ecx,[esp+0x80] | LEA_STACK | - | 0 | 0x80 |
| 138 | 0x005f7d99 | 0x005f7d95 | 8d4c2414 | lea ecx,[esp+0x14] | LEA_STACK | - | 0 | 0x14 |
| 139 | 0x005f7e65 | 0x005f7e59 | 8d4c2414 | lea ecx,[esp+0x14] | LEA_STACK | - | 0 | 0x14 |
| 140 | 0x005f7fb1 | - | - | - | NONE | - | 0 | - |
| 141 | 0x005f7fcf | 0x005f7fc7 | 8d4c2414 | lea ecx,[esp+0x14] | LEA_STACK | - | 0 | 0x14 |
| 142 | 0x005f804d | 0x005f803f | 8d8c2480000000 | lea ecx,[esp+0x80] | LEA_STACK | - | 0 | 0x80 |
| 143 | 0x005f806b | 0x005f8063 | 8d4c2414 | lea ecx,[esp+0x14] | LEA_STACK | - | 0 | 0x14 |
| 144 | 0x005f826b | 0x005f825f | 8d4c2414 | lea ecx,[esp+0x14] | LEA_STACK | - | 0 | 0x14 |
| 145 | 0x005f8455 | - | - | - | NONE | - | 0 | - |
| 146 | 0x005f847b | 0x005f846f | 8d4c2414 | lea ecx,[esp+0x14] | LEA_STACK | - | 0 | 0x14 |
| 147 | 0x005f8615 | - | - | - | NONE | - | 2 | - |
| 148 | 0x005f8819 | - | - | - | NONE | - | 0 | - |
| 149 | 0x005f883f | 0x005f883b | 8d4c2414 | lea ecx,[esp+0x14] | LEA_STACK | - | 0 | 0x14 |
| 150 | 0x005f8a35 | - | - | - | NONE | - | 0 | - |
| 151 | 0x005f8a5b | 0x005f8a4f | 8d4c2414 | lea ecx,[esp+0x14] | LEA_STACK | - | 0 | 0x14 |
| 152 | 0x005f8ccb | 0x005f8cb9 | 8d8c24f0010000 | lea ecx,[esp+0x1f0] | LEA_STACK | - | 0 | 0x1f0 |
| 153 | 0x005f8e8d | 0x005f8e81 | 8d4c2410 | lea ecx,[esp+0x10] | LEA_STACK | - | 0 | 0x10 |
| 154 | 0x005f8ff7 | 0x005f8feb | 8d4c2410 | lea ecx,[esp+0x10] | LEA_STACK | - | 0 | 0x10 |
| 155 | 0x005f9025 | 0x005f901d | 8d4c247c | lea ecx,[esp+0x7c] | LEA_STACK | - | 0 | 0x7c |
| 156 | 0x005f9052 | 0x005f9044 | 8d8c24e8000000 | lea ecx,[esp+0xe8] | LEA_STACK | - | 0 | 0xe8 |
| 157 | 0x005fb038 | 0x005fb02c | 8d4c2404 | lea ecx,[esp+0x4] | LEA_STACK | - | 0 | 0x4 |
| 158 | 0x005fba6f | 0x005fba63 | 8d4c241c | lea ecx,[esp+0x1c] | LEA_STACK | - | 0 | 0x1c |
| 159 | 0x005feee5 | 0x005feed9 | 8d4c2408 | lea ecx,[esp+0x8] | LEA_STACK | - | 0 | 0x8 |
| 160 | 0x00641e9b | 0x00641e8f | 8d4c240c | lea ecx,[esp+0xc] | LEA_STACK | - | 0 | 0xc |
| 161 | 0x00641ed0 | 0x00641ec4 | 8d4c2408 | lea ecx,[esp+0x8] | LEA_STACK | - | 0 | 0x8 |
| 162 | 0x0064202c | 0x00642020 | 8d4c2434 | lea ecx,[esp+0x34] | LEA_STACK | - | 0 | 0x34 |
| 163 | 0x0064210c | 0x00642100 | 8d4c2434 | lea ecx,[esp+0x34] | LEA_STACK | - | 0 | 0x34 |
| 164 | 0x0065f6f6 | 0x0065f6ea | 8d4c2468 | lea ecx,[esp+0x68] | LEA_STACK | - | 0 | 0x68 |
| 165 | 0x00668bd6 | 0x00668bca | 8d4c2474 | lea ecx,[esp+0x74] | LEA_STACK | - | 0 | 0x74 |
| 166 | 0x00679d71 | 0x00679d65 | 8d4c245c | lea ecx,[esp+0x5c] | LEA_STACK | - | 0 | 0x5c |
| 167 | 0x00679e80 | 0x00679e74 | 8d4c2468 | lea ecx,[esp+0x68] | LEA_STACK | - | 0 | 0x68 |
| 168 | 0x00679f37 | - | - | - | NONE | - | 0 | - |
| 169 | 0x00683ce9 | 0x00683cdd | 8d4c2474 | lea ecx,[esp+0x74] | LEA_STACK | - | 0 | 0x74 |
| 170 | 0x006867fb | 0x006867ef | 8d4c2468 | lea ecx,[esp+0x68] | LEA_STACK | - | 0 | 0x68 |
| 171 | 0x00686873 | 0x00686867 | 8d4c2470 | lea ecx,[esp+0x70] | LEA_STACK | - | 0 | 0x70 |
| 172 | 0x006875d6 | - | - | - | NONE | - | 0 | 0x0 |
| 173 | 0x00687909 | 0x006878f7 | 8d8c2484000000 | lea ecx,[esp+0x84] | LEA_STACK | - | 0 | 0x84 |
| 174 | 0x00687cb9 | - | - | - | NONE | - | 0 | - |
| 175 | 0x00687d6c | 0x00687d60 | 8d4c246c | lea ecx,[esp+0x6c] | LEA_STACK | - | 0 | 0x6c |
| 176 | 0x00687db9 | 0x00687dad | 8d4c246c | lea ecx,[esp+0x6c] | LEA_STACK | - | 0 | 0x6c |
| 177 | 0x0068eb7e | 0x0068eb72 | 8d4c2464 | lea ecx,[esp+0x64] | LEA_STACK | - | 0 | 0x64 |
| 178 | 0x00690795 | 0x00690789 | 8d4c2400 | lea ecx,[esp+0x0] | LEA_STACK | - | 0 | 0x0 |
| 179 | 0x00690aae | 0x00690aa2 | 8d4c2408 | lea ecx,[esp+0x8] | LEA_STACK | - | 0 | 0x8 |
| 180 | 0x00690b7e | 0x00690b72 | 8d4c2408 | lea ecx,[esp+0x8] | LEA_STACK | - | 0 | 0x8 |
| 181 | 0x006947d7 | 0x006947cb | 8d4c2444 | lea ecx,[esp+0x44] | LEA_STACK | - | 0 | 0x44 |
| 182 | 0x00694af5 | 0x00694ae9 | 8d4c2444 | lea ecx,[esp+0x44] | LEA_STACK | - | 0 | 0x44 |
| 183 | 0x006951cf | 0x006951c3 | 8d4c2444 | lea ecx,[esp+0x44] | LEA_STACK | - | 0 | 0x44 |
| 184 | 0x006953ea | 0x006953de | 8d4c2460 | lea ecx,[esp+0x60] | LEA_STACK | - | 0 | 0x60 |
| 185 | 0x0069543d | - | - | - | NONE | - | 0 | - |
| 186 | 0x006954ab | 0x0069549f | 8d4c2460 | lea ecx,[esp+0x60] | LEA_STACK | - | 0 | 0x60 |
| 187 | 0x00697a4d | 0x00697a45 | 8bcf | mov ecx,edi | MOV_REG | edi ← 窗口内无定义 | 0 | - |
| 188 | 0x00698c99 | 0x00698c8d | 8d4c2418 | lea ecx,[esp+0x18] | LEA_STACK | - | 0 | 0x18 |
| 189 | 0x0069996b | 0x0069995f | 8d4c2420 | lea ecx,[esp+0x20] | LEA_STACK | - | 0 | 0x20 |
| 190 | 0x0069a1d2 | 0x0069a1c6 | 8d4c246c | lea ecx,[esp+0x6c] | LEA_STACK | - | 0 | 0x6c |
| 191 | 0x0069a95e | 0x0069a952 | 8d4c2450 | lea ecx,[esp+0x50] | LEA_STACK | - | 0 | 0x50 |
| 192 | 0x0069e0e9 | 0x0069e0dd | 8d4c2404 | lea ecx,[esp+0x4] | LEA_STACK | - | 0 | 0x4 |
| 193 | 0x0069e4e9 | 0x0069e4dd | 8d4c2408 | lea ecx,[esp+0x8] | LEA_STACK | - | 0 | 0x8 |
| 194 | 0x0069e6f3 | 0x0069e6e7 | 8d4c2414 | lea ecx,[esp+0x14] | LEA_STACK | - | 0 | 0x14 |
| 195 | 0x0069e729 | 0x0069e71d | 8d4c240c | lea ecx,[esp+0xc] | LEA_STACK | - | 0 | 0xc |
| 196 | 0x0069e799 | 0x0069e78d | 8d4c2404 | lea ecx,[esp+0x4] | LEA_STACK | - | 0 | 0x4 |
| 197 | 0x006b5526 | 0x006b551a | 8d4c240c | lea ecx,[esp+0xc] | LEA_STACK | - | 0 | 0xc |
| 198 | 0x006b9d88 | 0x006b9d7c | 8d4c2448 | lea ecx,[esp+0x48] | LEA_STACK | - | 0 | 0x48 |
| 199 | 0x006ba102 | 0x006ba0f6 | 8d4c2448 | lea ecx,[esp+0x48] | LEA_STACK | - | 0 | 0x48 |
| 200 | 0x006c9c06 | 0x006c9bfa | 8d4c2420 | lea ecx,[esp+0x20] | LEA_STACK | - | 0 | 0x20 |
| 201 | 0x006c9c4b | 0x006c9c3f | 8d4c2420 | lea ecx,[esp+0x20] | LEA_STACK | - | 0 | 0x20 |
| 202 | 0x0071dd5e | 0x0071dd52 | 8d4c2410 | lea ecx,[esp+0x10] | LEA_STACK | - | 0 | 0x10 |
| 203 | 0x0072091d | 0x00720911 | 8d4c2438 | lea ecx,[esp+0x38] | LEA_STACK | - | 0 | 0x38 |
| 204 | 0x0072af02 | 0x0072aef6 | 8d4c2414 | lea ecx,[esp+0x14] | LEA_STACK | - | 0 | 0x14 |
| 205 | 0x007347fc | 0x007347f0 | 8d4c2420 | lea ecx,[esp+0x20] | LEA_STACK | - | 0 | 0x20 |
| 206 | 0x00734942 | 0x00734936 | 8d4c2420 | lea ecx,[esp+0x20] | LEA_STACK | - | 0 | 0x20 |
| 207 | 0x00734cd4 | 0x00734cc8 | 8d4c2428 | lea ecx,[esp+0x28] | LEA_STACK | - | 0 | 0x28 |
| 208 | 0x00734d10 | - | - | - | NONE | - | 1 | - |
| 209 | 0x0074b602 | 0x0074b5f6 | 8d4c2418 | lea ecx,[esp+0x18] | LEA_STACK | - | 0 | 0x18 |
| 210 | 0x00759538 | 0x00759530 | 8bce | mov ecx,esi | MOV_REG | esi ← 窗口内无定义 | 0 | - |
| 211 | 0x00764afb | 0x00764aef | 8d4c244c | lea ecx,[esp+0x4c] | LEA_STACK | - | 0 | 0x4c |
| 212 | 0x00764b17 | 0x00764b0b | 8d4c244c | lea ecx,[esp+0x4c] | LEA_STACK | - | 0 | 0x4c |
| 213 | 0x00764f16 | 0x00764f0a | 8d4c2474 | lea ecx,[esp+0x74] | LEA_STACK | - | 0 | 0x74 |
| 214 | 0x007650f1 | 0x007650e5 | 8d4c2458 | lea ecx,[esp+0x58] | LEA_STACK | - | 0 | 0x58 |
| 215 | 0x007651a6 | 0x00765194 | 8d8c24b0000000 | lea ecx,[esp+0xb0] | LEA_STACK | - | 0 | 0xb0 |
| 216 | 0x007652a2 | 0x00765296 | 8d4c2454 | lea ecx,[esp+0x54] | LEA_STACK | - | 0 | 0x54 |
| 217 | 0x00765361 | 0x0076534f | 8d8c24ac000000 | lea ecx,[esp+0xac] | LEA_STACK | - | 0 | 0xac |
| 218 | 0x007654f1 | 0x007654e5 | 8d4c244c | lea ecx,[esp+0x4c] | LEA_STACK | - | 0 | 0x4c |
| 219 | 0x00765566 | 0x00765554 | 8d8c24a4000000 | lea ecx,[esp+0xa4] | LEA_STACK | - | 0 | 0xa4 |
| 220 | 0x007655f2 | 0x007655e6 | 8d4c2400 | lea ecx,[esp+0x0] | LEA_STACK | - | 0 | 0x0 |
| 221 | 0x00768f1a | 0x00768f0e | 8d4c2468 | lea ecx,[esp+0x68] | LEA_STACK | - | 0 | 0x68 |
| 222 | 0x00769118 | 0x0076910c | 8d4c242c | lea ecx,[esp+0x2c] | LEA_STACK | - | 0 | 0x2c |
| 223 | 0x0076c6be | 0x0076c6b2 | 8d4c2468 | lea ecx,[esp+0x68] | LEA_STACK | - | 0 | 0x68 |
| 224 | 0x0076d75d | 0x0076d751 | 8d4c2474 | lea ecx,[esp+0x74] | LEA_STACK | - | 0 | 0x74 |
| 225 | 0x0076fc40 | 0x0076fc34 | 8d4c2410 | lea ecx,[esp+0x10] | LEA_STACK | - | 0 | 0x10 |
| 226 | 0x0076fd00 | 0x0076fcf4 | 8d4c2410 | lea ecx,[esp+0x10] | LEA_STACK | - | 0 | 0x10 |
| 227 | 0x00778485 | 0x00778479 | 8d4c2444 | lea ecx,[esp+0x44] | LEA_STACK | - | 0 | 0x44 |
| 228 | 0x007789e7 | 0x007789db | 8d4c2468 | lea ecx,[esp+0x68] | LEA_STACK | - | 0 | 0x68 |
| 229 | 0x00778aaa | 0x00778a98 | 8d8c2484000000 | lea ecx,[esp+0x84] | LEA_STACK | - | 0 | 0x84 |
| 230 | 0x00778b8e | 0x00778b7c | 8d8c2484000000 | lea ecx,[esp+0x84] | LEA_STACK | - | 0 | 0x84 |
| 231 | 0x00778f1a | 0x00778f08 | 8d8c2488000000 | lea ecx,[esp+0x88] | LEA_STACK | - | 0 | 0x88 |
| 232 | 0x00779761 | 0x00779755 | 8d4c2444 | lea ecx,[esp+0x44] | LEA_STACK | - | 0 | 0x44 |
| 233 | 0x00779817 | 0x0077980b | 8d4c2444 | lea ecx,[esp+0x44] | LEA_STACK | - | 0 | 0x44 |
| 234 | 0x00779931 | 0x00779925 | 8d4c2448 | lea ecx,[esp+0x48] | LEA_STACK | - | 0 | 0x48 |
| 235 | 0x00779971 | 0x00779965 | 8d4c2444 | lea ecx,[esp+0x44] | LEA_STACK | - | 0 | 0x44 |
| 236 | 0x00779a27 | 0x00779a1b | 8d4c2444 | lea ecx,[esp+0x44] | LEA_STACK | - | 0 | 0x44 |
| 237 | 0x00779b41 | 0x00779b35 | 8d4c2448 | lea ecx,[esp+0x48] | LEA_STACK | - | 0 | 0x48 |
| 238 | 0x00779c7e | 0x00779c72 | 8d4c2454 | lea ecx,[esp+0x54] | LEA_STACK | - | 0 | 0x54 |
| 239 | 0x00779dbf | 0x00779db3 | 8d4c2450 | lea ecx,[esp+0x50] | LEA_STACK | - | 0 | 0x50 |
| 240 | 0x00779efe | - | - | - | NONE | - | 0 | - |
| 241 | 0x0077a03f | 0x0077a033 | 8d4c2450 | lea ecx,[esp+0x50] | LEA_STACK | - | 0 | 0x50 |
| 242 | 0x0077a47f | 0x0077a473 | 8d4c245c | lea ecx,[esp+0x5c] | LEA_STACK | - | 0 | 0x5c |
| 243 | 0x007883a4 | 0x00788392 | 8d8c2408010000 | lea ecx,[esp+0x108] | LEA_STACK | - | 0 | 0x108 |
| 244 | 0x007af9eb | 0x007af9df | 8d4c2428 | lea ecx,[esp+0x28] | LEA_STACK | - | 0 | 0x28 |
| 245 | 0x007afca0 | 0x007afc94 | 8d4c2430 | lea ecx,[esp+0x30] | LEA_STACK | - | 0 | 0x30 |
| 246 | 0x007afd0d | 0x007afd01 | 8d4c2430 | lea ecx,[esp+0x30] | LEA_STACK | - | 0 | 0x30 |
| 247 | 0x007afd7a | 0x007afd6e | 8d4c2430 | lea ecx,[esp+0x30] | LEA_STACK | - | 0 | 0x30 |
| 248 | 0x007afea9 | 0x007afe9d | 8d4c2430 | lea ecx,[esp+0x30] | LEA_STACK | - | 0 | 0x30 |
| 249 | 0x007b04ef | 0x007b04e3 | 8d4c2408 | lea ecx,[esp+0x8] | LEA_STACK | - | 0 | 0x8 |
| 250 | 0x007b0538 | 0x007b052c | 8d4c2408 | lea ecx,[esp+0x8] | LEA_STACK | - | 0 | 0x8 |
| 251 | 0x007b0581 | 0x007b0575 | 8d4c2408 | lea ecx,[esp+0x8] | LEA_STACK | - | 0 | 0x8 |

## 3. push 数与栈槽准备分桶

- 全样本 push 指令总数 = **7**，平均每调用点 0.03

| 窗口内 push 数 | 调用点数 | 占比 |
|---:|---:|---:|
| 0 | 246 | 98.0% |
| 1 | 3 | 1.2% |
| 2 | 2 | 0.8% |

### 3.1 代表性窗口 hex 片段（每桶取首个调用点，列调用点前 0x40 原始字节）

- push数=0，call 0x004014cc，窗口 hex：`8bf78bd18bfb83c9fff2ae8bca4fc1e902f3a58bca83e103f3a433db8d4c2478c7442420b0167e00899c2484000000e8909903008d4c2420c744242068167e00`
- push数=2，call 0x00401959，窗口 hex：`c786180100000000000085c974108b016a01ff10c78610010000000000005ec3909090909090908b4118c3909090909090909090909090568bf1c70668167e00`
- push数=1，call 0x00531872，窗口 hex：`44247068167e00e84203f0ffe959ffffff891ddceca800ebba8d8c24c8000000c7442470b0167e00899c24d4000000e8ea95f0ff8d4c2470c744247068167e00`

- 口径说明：push 数仅统计从最后一次 ecx 定义到 call 之间的 push（避免把前序调用的 push 算入），为静态计数，不等于调用约定事实；禁止据此把 cdecl/thiscall 当事实。

## 4. 结论表

| 假设 | 判定 | 依据 |
|---|---|---|
| H1（同一 this 族：lea ecx,[esp+X] 或同源栈槽链） | 支持 | LEA_STACK+MOV_REG+MOV_MEM 占比 92.8%；主导类 LEA_STACK=229 |
| H2（不同对象/全局：mov ecx,[globalVA] 或 imm 分散） | 弱支持/不成立 | MOV_GLOBAL+MOV_IMM 占比 0.0% |
| H3（跨块不可判/ecx 经 call 返回或 pop） | 部分保留 | NONE+CALLRET+OTHER+POP 占比 7.2% |

### 4.1 分类计数（结论表引用）

| 分类 | 数量 |
|---|---:|
| LEA_STACK | 229 |
| NONE | 18 |
| MOV_REG | 4 |

### 4.2 仍缺证据 / 边界

- 仅做 0x40 字节线性反汇编，跨 basic block 的控制流合并（如 ecx 由前序跳转块定义）不能静态闭合；对应 NONE/OTHER/CALLRET 计入 H3。
- `MOV_IMM` 即使立即数形似 VA，也不升级为“函数指针/全局符号”；`MOV_GLOBAL` 仅指 eip 相对 `[disp]` 的静态表示。
- push 数与栈槽 disp 仅为静态准备统计，不足以判定调用约定；不得写成 cdecl/thiscall 事实。
- 本轮不启动 `gamemd.exe`、不做运行期推断、不猜测符号名或类名。

## 5. 正反控同命令汇总（再列一次）

- 正控：`0x00431b80` E8 rel32 直接命中 = 251（期望 251，实际匹配 `True`）
- 反控：`0x00431b7f` E8 rel32 直接命中 = 0（期望 0，实际匹配 `True`）
- E8 错锚控制：目标 `0x00431b81` 命中 = 0，不等于 251 → `True`

## 6. 轮次与实际耗时（供主会话回填）

- 实际轮次：_R17 主会话原地执行（executor 本轮共 1 次取证命令 + 1 次脚本写入；详细轮次由主会话回填）_
- 脚本实测耗时：1.07s
- OVERTIME：实际轮次 14 / 耗时 168s / OVERTIME NO

