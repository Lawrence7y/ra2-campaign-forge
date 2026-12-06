# S432-R432-S1 EVIDENCE

- 任务编号：S432-R432-S1（角色=exec，家族=hy4，provider=magpie-anthropic，model=work/cn:hy4flash-free）
- 实际轮次：22（任务2431实派 max_turns=80）
- OVERTIME：no OVERTIME
- 性质：纯静态取证（t628 本机），未启动 gamemd.exe、未做运行期推断、未猜符号/类名；所有数字先实测后填。
- 边界声明：**本卡未修改任何业务/门禁/台账/四件套文件**；仅写入本目录（EVIDENCE.md + _forensic.py 取证脚本）。结论需主会话复算。
- 取证脚本：`_r432/S432-R432-S1/_forensic.py`（单脚本一次运行全量输出，3.58s）

---

## 0. 取证口径与环境（一次运行全量输出）

- EXE：`/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe`
- sha256 实测=`73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`；期望=`73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`；匹配=`True`
- 工具：pefile 2024.8.26 / capstone 5.0.7 / CS_MODE_32；未启动 gamemd.exe
- 口径：严格 E8 rel32（image base + 指令VA + 5 + signed(rel32) == 目标）；全段流式 bytes.find 扫描，单块 <=64KB；命中地址才 detail=True。
- 分型口径：对每调用点反汇编 [callVA-0x40, callVA)，起点偏移 d=0..15 投票（要求末条指令终点恰为 callVA，即 exact 对齐）；排除 test/cmp/push/nop/bt/prefetchnta 等只读指令的 regs_write 误报；用显式 operands[0].type==REG && reg==ECX 判 ecx 写；取最后一个写 ecx 指令分型（call 归 CALLRET，不可判）。
- 边界：不做运行期推断、不猜符号/类名、不把数据等价升格为函数指针语义。

- ImageBase=0x00400000；VA→raw=VA-0x400000
- .text VA 0x00401000..0x007e038d，VSize=0x3df38d，RawSize=0x3e0000，RawPtr=0x1000，chars=0x60000020

## 1. 正反控（同命令输出）

- 正控：E8 直调 0x00431b80 = **251**（期望 251，匹配 `True`）
- 反控错锚：E8 直调 0x00431b7f = **0**（期望 0，匹配 `True`）
- 反控虚构：E8 直调 0x0065ca70 = **0**（应为非目标，匹配 `True`）

## 2. 三种分类计数与起点投票

- 起点投票 d 分布：{0: 234, 1: 13, 2: 1, 3: 2, 4: 1}；exact 对齐点=251/251

| 分类 | 数量 | 占比 |
|---|---:|---:|
| LEA_STACK | 246 | 98.0% |
| MOV_REG | 4 | 1.6% |
| CALLRET | 1 | 0.4% |
| **合计** | **251** | 100% |

## 3. LEA_STACK 246 处 disp 直方图

- LEA_STACK 实测=246；disp 不同取值数=61
- 基址分布：esp=246

| disp(hex) | disp(dec) | 次数 | 占 LEA_STACK |
|---|---:|---:|---:|
| 0x0 | 0 | 5 | 2.0% |
| 0x4 | 4 | 7 | 2.8% |
| 0x8 | 8 | 12 | 4.9% |
| 0xc | 12 | 14 | 5.7% |
| 0x10 | 16 | 24 | 9.8% |
| 0x14 | 20 | 17 | 6.9% |
| 0x18 | 24 | 8 | 3.3% |
| 0x1c | 28 | 1 | 0.4% |
| 0x20 | 32 | 9 | 3.7% |
| 0x28 | 40 | 5 | 2.0% |
| 0x2c | 44 | 4 | 1.6% |
| 0x30 | 48 | 4 | 1.6% |
| 0x34 | 52 | 2 | 0.8% |
| 0x38 | 56 | 3 | 1.2% |
| 0x3c | 60 | 1 | 0.4% |
| 0x40 | 64 | 1 | 0.4% |
| 0x44 | 68 | 11 | 4.5% |
| 0x48 | 72 | 6 | 2.4% |
| 0x4c | 76 | 10 | 4.1% |
| 0x50 | 80 | 8 | 3.3% |
| 0x54 | 84 | 8 | 3.3% |
| 0x58 | 88 | 2 | 0.8% |
| 0x5c | 92 | 2 | 0.8% |
| 0x60 | 96 | 3 | 1.2% |
| 0x64 | 100 | 2 | 0.8% |
| 0x68 | 104 | 11 | 4.5% |
| 0x6c | 108 | 3 | 1.2% |
| 0x70 | 112 | 4 | 1.6% |
| 0x74 | 116 | 5 | 2.0% |
| 0x78 | 120 | 1 | 0.4% |
| 0x7c | 124 | 2 | 0.8% |
| 0x80 | 128 | 9 | 3.7% |
| 0x84 | 132 | 6 | 2.4% |
| 0x88 | 136 | 1 | 0.4% |
| 0x98 | 152 | 3 | 1.2% |
| 0xa0 | 160 | 1 | 0.4% |
| 0xa4 | 164 | 1 | 0.4% |
| 0xac | 172 | 1 | 0.4% |
| 0xb0 | 176 | 2 | 0.8% |
| 0xb8 | 184 | 1 | 0.4% |
| 0xc0 | 192 | 2 | 0.8% |
| 0xcc | 204 | 2 | 0.8% |
| 0xd0 | 208 | 1 | 0.4% |
| 0xd4 | 212 | 1 | 0.4% |
| 0xe8 | 232 | 2 | 0.8% |
| 0xfc | 252 | 1 | 0.4% |
| 0x104 | 260 | 3 | 1.2% |
| 0x108 | 264 | 1 | 0.4% |
| 0x13c | 316 | 1 | 0.4% |
| 0x170 | 368 | 1 | 0.4% |
| 0x1f0 | 496 | 1 | 0.4% |
| 0x214 | 532 | 1 | 0.4% |
| 0x2a8 | 680 | 1 | 0.4% |
| 0x314 | 788 | 1 | 0.4% |
| 0x33c | 828 | 1 | 0.4% |
| 0x3a8 | 936 | 1 | 0.4% |
| 0x494 | 1172 | 1 | 0.4% |
| 0x500 | 1280 | 1 | 0.4% |
| 0x56c | 1388 | 1 | 0.4% |
| 0x5d8 | 1496 | 1 | 0.4% |
| 0x644 | 1604 | 1 | 0.4% |

- 最高 3 种 disp：[('0x10', 24), ('0x14', 17), ('0xc', 14)]，合计 55/246 = 22.4%
- 最高 8 种 disp 合计 108/246 = 43.9%
- 判据：H1 要求 <=3 种取值高度集中；H2 要求 >=8 种取值且与代码区段相关。

## 4. 按调用者所在 0x1000 区段分组的 disp 表

| 区段(0x1000) | LEA 点数 | disp 直方图 |
|---|---:|---|
| 0x401000 | 2 | 0x20×2 |
| 0x406000 | 1 | 0x2c×1 |
| 0x428000 | 2 | 0x4×1, 0x70×1 |
| 0x45f000 | 6 | 0x8×1, 0x10×2, 0x74×1, 0x7c×1, 0xe8×1 |
| 0x465000 | 2 | 0xc×1, 0x78×1 |
| 0x473000 | 2 | 0x10×1, 0x14×1 |
| 0x479000 | 2 | 0x50×2 |
| 0x49c000 | 6 | 0x68×1, 0xcc×2, 0xd0×1, 0xd4×1, 0x13c×1 |
| 0x49d000 | 5 | 0xc×3, 0x10×1, 0x50×1 |
| 0x49e000 | 1 | 0x58×1 |
| 0x4a3000 | 2 | 0xc×2 |
| 0x4b6000 | 1 | 0x2a8×1 |
| 0x4b9000 | 1 | 0x314×1 |
| 0x4c4000 | 1 | 0xa0×1 |
| 0x4c9000 | 1 | 0x4×1 |
| 0x4f1000 | 4 | 0x48×2, 0x54×2 |
| 0x4f3000 | 3 | 0xc×1, 0x14×1, 0x80×1 |
| 0x52c000 | 4 | 0x14×1, 0x18×1, 0x2c×2 |
| 0x52d000 | 6 | 0x98×3, 0x104×2, 0x170×1 |
| 0x530000 | 9 | 0x10×9 |
| 0x531000 | 7 | 0x4×2, 0x10×2, 0x3c×1, 0x70×2 |
| 0x533000 | 2 | 0x64×1, 0x68×1 |
| 0x535000 | 5 | 0x54×3, 0xc0×2 |
| 0x537000 | 2 | 0x4c×1, 0xb8×1 |
| 0x538000 | 3 | 0x0×2, 0x18×1 |
| 0x539000 | 1 | 0x18×1 |
| 0x546000 | 8 | 0x214×1, 0x33c×1, 0x3a8×1, 0x494×1, 0x500×1, 0x56c×1, 0x5d8×1, 0x644×1 |
| 0x547000 | 1 | 0xc×1 |
| 0x559000 | 2 | 0x8×1, 0x38×1 |
| 0x55c000 | 1 | 0x84×1 |
| 0x596000 | 1 | 0x44×1 |
| 0x597000 | 5 | 0x4c×3, 0x50×2 |
| 0x5b3000 | 1 | 0x38×1 |
| 0x5b4000 | 2 | 0x20×2 |
| 0x5b8000 | 1 | 0x18×1 |
| 0x5b9000 | 1 | 0x10×1 |
| 0x5ba000 | 1 | 0x104×1 |
| 0x5bf000 | 1 | 0x44×1 |
| 0x5c0000 | 2 | 0x14×2 |
| 0x5c1000 | 2 | 0x44×1, 0x4c×1 |
| 0x5cb000 | 2 | 0x8×2 |
| 0x5cc000 | 2 | 0x10×2 |
| 0x5ce000 | 2 | 0x28×2 |
| 0x5cf000 | 3 | 0x68×3 |
| 0x5d3000 | 2 | 0xc×2 |
| 0x5d5000 | 1 | 0x10×1 |
| 0x5d6000 | 1 | 0xc×1 |
| 0x5d7000 | 1 | 0xb0×1 |
| 0x5e5000 | 1 | 0xfc×1 |
| 0x5e6000 | 2 | 0x4c×2 |
| 0x5e7000 | 4 | 0x14×1, 0x18×2, 0x40×1 |
| 0x5f7000 | 7 | 0x14×4, 0x80×3 |
| 0x5f8000 | 13 | 0x10×2, 0x14×5, 0x80×5, 0x1f0×1 |
| 0x5f9000 | 2 | 0x7c×1, 0xe8×1 |
| 0x5fb000 | 2 | 0x4×1, 0x1c×1 |
| 0x5fe000 | 1 | 0x8×1 |
| 0x641000 | 2 | 0x8×1, 0xc×1 |
| 0x642000 | 2 | 0x34×2 |
| 0x65f000 | 1 | 0x68×1 |
| 0x668000 | 1 | 0x74×1 |
| 0x679000 | 3 | 0x0×1, 0x5c×1, 0x68×1 |
| 0x683000 | 1 | 0x74×1 |
| 0x686000 | 2 | 0x68×1, 0x70×1 |
| 0x687000 | 5 | 0x6c×2, 0x84×3 |
| 0x68e000 | 1 | 0x64×1 |
| 0x690000 | 3 | 0x0×1, 0x8×2 |
| 0x694000 | 2 | 0x44×2 |
| 0x695000 | 4 | 0x44×1, 0x60×3 |
| 0x698000 | 1 | 0x18×1 |
| 0x699000 | 1 | 0x20×1 |
| 0x69a000 | 2 | 0x50×1, 0x6c×1 |
| 0x69e000 | 5 | 0x4×2, 0x8×1, 0xc×1, 0x14×1 |
| 0x6b5000 | 1 | 0xc×1 |
| 0x6b9000 | 1 | 0x48×1 |
| 0x6ba000 | 1 | 0x48×1 |
| 0x6c9000 | 2 | 0x20×2 |
| 0x71d000 | 1 | 0x10×1 |
| 0x720000 | 1 | 0x38×1 |
| 0x72a000 | 1 | 0x14×1 |
| 0x734000 | 4 | 0x20×2, 0x28×2 |
| 0x74b000 | 1 | 0x18×1 |
| 0x764000 | 3 | 0x4c×2, 0x74×1 |
| 0x765000 | 7 | 0x0×1, 0x4c×1, 0x54×1, 0x58×1, 0xa4×1, 0xac×1, 0xb0×1 |
| 0x768000 | 1 | 0x68×1 |
| 0x769000 | 1 | 0x2c×1 |
| 0x76c000 | 1 | 0x68×1 |
| 0x76d000 | 1 | 0x74×1 |
| 0x76f000 | 2 | 0x10×2 |
| 0x778000 | 5 | 0x44×1, 0x68×1, 0x84×2, 0x88×1 |
| 0x779000 | 9 | 0x44×4, 0x48×2, 0x50×1, 0x54×2 |
| 0x77a000 | 2 | 0x50×1, 0x5c×1 |
| 0x788000 | 1 | 0x108×1 |
| 0x7af000 | 5 | 0x28×1, 0x30×4 |
| 0x7b0000 | 3 | 0x8×3 |

- 含 LEA_STACK 的区段数=94；每区段 avg disp 种类=1.77
- 跨区段复用情况：同一 disp 出现在 >=5 个区段的取值：0x4(5区段), 0x8(8区段), 0xc(10区段), 0x10(11区段), 0x14(9区段), 0x18(7区段), 0x20(5区段), 0x44(7区段), 0x4c(6区段), 0x50(6区段), 0x68(9区段), 0x74(5区段)

## 5. 调用者函数入口 8 字节帧建立模式分布

- 口径说明：对每调用点向前回溯 <=0x600 字节，寻找标准序言（55 8bec / 83ec imm8 / 81ec imm32），且要求从该入口线性反汇编可到达 callVA（中途无 ret/int3）。取最近满足者。这是**静态线性反汇编定位**，非 CFG 完全确认，见 §7 边界。

| 帧模式 | 数量 | 占比 | 代表(call VA / 窗口首指令) |
|---|---:|---:|---|
| NO_STD_ENTRY | 250 | 99.6% | 0x004014cc / - |
| PUSH_EBP_MOV_EBP_ESP | 1 | 0.4% | 0x004b6cef / 0x004b6c30 558bec83e4f881ec |

- 定位到标准入口的调用点数=1；entry→call 距离 min=0xbf, max=0xbf, avg=191.0 bytes

### 5.1 LEA_STACK 子集的帧模式（与 disp 交叉）

| 帧模式 | LEA_STACK 数 | 占 LEA_STACK |
|---|---:|---:|
| NO_STD_ENTRY | 245 | 99.6% |
| PUSH_EBP_MOV_EBP_ESP | 1 | 0.4% |

## 6. 逐调用点明细（251 行）

| # | call VA | vote d | exact | 分类 | 最后定义 VA | hex | 解码 | disp | 基址 |
|---:|---|---:|:---:|---|---|---|---|---:|---|
| 1 | 0x004014cc | 0 | True | LEA_STACK | 0x004014c0 | 8d4c2420 | lea ecx,[esp+0x20] | 0x20 | esp |
| 2 | 0x00401567 | 0 | True | LEA_STACK | 0x0040155b | 8d4c2420 | lea ecx,[esp+0x20] | 0x20 | esp |
| 3 | 0x00401959 | 0 | True | CALLRET | 0x0040192b | ff10 | call | - | - |
| 4 | 0x004019c0 | 0 | True | MOV_REG | 0x004019b8 | 8bce | mov ecx,esi | - | - |
| 5 | 0x00406c87 | 0 | True | LEA_STACK | 0x00406c7b | 8d4c242c | lea ecx,[esp+0x2c] | 0x2c | esp |
| 6 | 0x00428d87 | 0 | True | LEA_STACK | 0x00428d7b | 8d4c2470 | lea ecx,[esp+0x70] | 0x70 | esp |
| 7 | 0x00428dcd | 0 | True | LEA_STACK | 0x00428dc1 | 8d4c2404 | lea ecx,[esp+0x4] | 0x4 | esp |
| 8 | 0x0045f120 | 0 | True | LEA_STACK | 0x0045f114 | 8d4c2474 | lea ecx,[esp+0x74] | 0x74 | esp |
| 9 | 0x0045f14a | 0 | True | LEA_STACK | 0x0045f13e | 8d4c2408 | lea ecx,[esp+0x8] | 0x8 | esp |
| 10 | 0x0045fc43 | 0 | True | LEA_STACK | 0x0045fc3b | 8d4c2410 | lea ecx,[esp+0x10] | 0x10 | esp |
| 11 | 0x0045fca8 | 0 | True | LEA_STACK | 0x0045fca0 | 8d4c247c | lea ecx,[esp+0x7c] | 0x7c | esp |
| 12 | 0x0045fe0c | 0 | True | LEA_STACK | 0x0045fe04 | 8d4c2410 | lea ecx,[esp+0x10] | 0x10 | esp |
| 13 | 0x0045fe3d | 0 | True | LEA_STACK | 0x0045fe2f | 8d8c24e8000000 | lea ecx,[esp+0xe8] | 0xe8 | esp |
| 14 | 0x00465a39 | 0 | True | LEA_STACK | 0x00465a2d | 8d4c240c | lea ecx,[esp+0xc] | 0xc | esp |
| 15 | 0x00465ad9 | 0 | True | LEA_STACK | 0x00465acd | 8d4c2478 | lea ecx,[esp+0x78] | 0x78 | esp |
| 16 | 0x00473ee8 | 0 | True | LEA_STACK | 0x00473edc | 8d4c2410 | lea ecx,[esp+0x10] | 0x10 | esp |
| 17 | 0x00473fa5 | 0 | True | LEA_STACK | 0x00473f99 | 8d4c2414 | lea ecx,[esp+0x14] | 0x14 | esp |
| 18 | 0x0047955e | 0 | True | LEA_STACK | 0x00479556 | 8d4c2450 | lea ecx,[esp+0x50] | 0x50 | esp |
| 19 | 0x00479623 | 0 | True | LEA_STACK | 0x0047961b | 8d4c2450 | lea ecx,[esp+0x50] | 0x50 | esp |
| 20 | 0x0049c07b | 0 | True | LEA_STACK | 0x0049c073 | 8d4c2468 | lea ecx,[esp+0x68] | 0x68 | esp |
| 21 | 0x0049c0b1 | 0 | True | LEA_STACK | 0x0049c0a3 | 8d8c24d4000000 | lea ecx,[esp+0xd4] | 0xd4 | esp |
| 22 | 0x0049c53e | 1 | True | LEA_STACK | 0x0049c52c | 8d8c24cc000000 | lea ecx,[esp+0xcc] | 0xcc | esp |
| 23 | 0x0049c58c | 0 | True | LEA_STACK | 0x0049c57a | 8d8c24cc000000 | lea ecx,[esp+0xcc] | 0xcc | esp |
| 24 | 0x0049ca96 | 0 | True | LEA_STACK | 0x0049ca88 | 8d8c24d0000000 | lea ecx,[esp+0xd0] | 0xd0 | esp |
| 25 | 0x0049cacc | 0 | True | LEA_STACK | 0x0049cabe | 8d8c243c010000 | lea ecx,[esp+0x13c] | 0x13c | esp |
| 26 | 0x0049d1d9 | 0 | True | LEA_STACK | 0x0049d1cd | 8d4c240c | lea ecx,[esp+0xc] | 0xc | esp |
| 27 | 0x0049d37d | 0 | True | LEA_STACK | 0x0049d371 | 8d4c2410 | lea ecx,[esp+0x10] | 0x10 | esp |
| 28 | 0x0049d447 | 0 | True | LEA_STACK | 0x0049d43b | 8d4c240c | lea ecx,[esp+0xc] | 0xc | esp |
| 29 | 0x0049d66a | 0 | True | LEA_STACK | 0x0049d65e | 8d4c240c | lea ecx,[esp+0xc] | 0xc | esp |
| 30 | 0x0049db5c | 0 | True | LEA_STACK | 0x0049db50 | 8d4c2450 | lea ecx,[esp+0x50] | 0x50 | esp |
| 31 | 0x0049e39a | 0 | True | LEA_STACK | 0x0049e38e | 8d4c2458 | lea ecx,[esp+0x58] | 0x58 | esp |
| 32 | 0x004a3959 | 0 | True | LEA_STACK | 0x004a394d | 8d4c240c | lea ecx,[esp+0xc] | 0xc | esp |
| 33 | 0x004a3a00 | 0 | True | LEA_STACK | 0x004a39f4 | 8d4c240c | lea ecx,[esp+0xc] | 0xc | esp |
| 34 | 0x004b6cef | 0 | True | LEA_STACK | 0x004b6ce1 | 8d8c24a8020000 | lea ecx,[esp+0x2a8] | 0x2a8 | esp |
| 35 | 0x004b9684 | 0 | True | LEA_STACK | 0x004b9672 | 8d8c2414030000 | lea ecx,[esp+0x314] | 0x314 | esp |
| 36 | 0x004c493f | 0 | True | LEA_STACK | 0x004c492d | 8d8c24a0000000 | lea ecx,[esp+0xa0] | 0xa0 | esp |
| 37 | 0x004c91a4 | 0 | True | LEA_STACK | 0x004c9198 | 8d4c2404 | lea ecx,[esp+0x4] | 0x4 | esp |
| 38 | 0x004f1bcb | 0 | True | LEA_STACK | 0x004f1bbf | 8d4c2448 | lea ecx,[esp+0x48] | 0x48 | esp |
| 39 | 0x004f1c8e | 0 | True | LEA_STACK | 0x004f1c82 | 8d4c2448 | lea ecx,[esp+0x48] | 0x48 | esp |
| 40 | 0x004f1e1a | 0 | True | LEA_STACK | 0x004f1e0e | 8d4c2454 | lea ecx,[esp+0x54] | 0x54 | esp |
| 41 | 0x004f1eaf | 0 | True | LEA_STACK | 0x004f1ea3 | 8d4c2454 | lea ecx,[esp+0x54] | 0x54 | esp |
| 42 | 0x004f302b | 0 | True | LEA_STACK | 0x004f3023 | 8d4c2414 | lea ecx,[esp+0x14] | 0x14 | esp |
| 43 | 0x004f3058 | 1 | True | LEA_STACK | 0x004f304a | 8d8c2480000000 | lea ecx,[esp+0x80] | 0x80 | esp |
| 44 | 0x004f37ef | 0 | True | LEA_STACK | 0x004f37e3 | 8d4c240c | lea ecx,[esp+0xc] | 0xc | esp |
| 45 | 0x0052cc99 | 0 | True | LEA_STACK | 0x0052cc8d | 8d4c2418 | lea ecx,[esp+0x18] | 0x18 | esp |
| 46 | 0x0052cd5a | 0 | True | LEA_STACK | 0x0052cd4e | 8d4c2414 | lea ecx,[esp+0x14] | 0x14 | esp |
| 47 | 0x0052cf0b | 0 | True | LEA_STACK | 0x0052ceff | 8d4c242c | lea ecx,[esp+0x2c] | 0x2c | esp |
| 48 | 0x0052cffe | 0 | True | LEA_STACK | 0x0052cff6 | 8d4c242c | lea ecx,[esp+0x2c] | 0x2c | esp |
| 49 | 0x0052d091 | 0 | True | LEA_STACK | 0x0052d083 | 8d8c2498000000 | lea ecx,[esp+0x98] | 0x98 | esp |
| 50 | 0x0052d2ae | 0 | True | LEA_STACK | 0x0052d2a0 | 8d8c2404010000 | lea ecx,[esp+0x104] | 0x104 | esp |
| 51 | 0x0052d2db | 0 | True | LEA_STACK | 0x0052d2cd | 8d8c2498000000 | lea ecx,[esp+0x98] | 0x98 | esp |
| 52 | 0x0052d3a5 | 0 | True | LEA_STACK | 0x0052d397 | 8d8c2470010000 | lea ecx,[esp+0x170] | 0x170 | esp |
| 53 | 0x0052d3d2 | 0 | True | LEA_STACK | 0x0052d3c4 | 8d8c2404010000 | lea ecx,[esp+0x104] | 0x104 | esp |
| 54 | 0x0052d3ff | 0 | True | LEA_STACK | 0x0052d3f1 | 8d8c2498000000 | lea ecx,[esp+0x98] | 0x98 | esp |
| 55 | 0x005304a7 | 0 | True | LEA_STACK | 0x0053049f | 8d4c2410 | lea ecx,[esp+0x10] | 0x10 | esp |
| 56 | 0x00530628 | 0 | True | LEA_STACK | 0x00530620 | 8d4c2410 | lea ecx,[esp+0x10] | 0x10 | esp |
| 57 | 0x005306b1 | 0 | True | LEA_STACK | 0x005306a9 | 8d4c2410 | lea ecx,[esp+0x10] | 0x10 | esp |
| 58 | 0x0053073a | 0 | True | LEA_STACK | 0x00530732 | 8d4c2410 | lea ecx,[esp+0x10] | 0x10 | esp |
| 59 | 0x00530a7c | 0 | True | LEA_STACK | 0x00530a70 | 8d4c2410 | lea ecx,[esp+0x10] | 0x10 | esp |
| 60 | 0x00530b14 | 0 | True | LEA_STACK | 0x00530b08 | 8d4c2410 | lea ecx,[esp+0x10] | 0x10 | esp |
| 61 | 0x00530bb1 | 0 | True | LEA_STACK | 0x00530ba9 | 8d4c2410 | lea ecx,[esp+0x10] | 0x10 | esp |
| 62 | 0x00530c3a | 0 | True | LEA_STACK | 0x00530c32 | 8d4c2410 | lea ecx,[esp+0x10] | 0x10 | esp |
| 63 | 0x00530ca8 | 0 | True | LEA_STACK | 0x00530ca0 | 8d4c2410 | lea ecx,[esp+0x10] | 0x10 | esp |
| 64 | 0x005311c6 | 0 | True | LEA_STACK | 0x005311be | 8d4c2410 | lea ecx,[esp+0x10] | 0x10 | esp |
| 65 | 0x00531231 | 0 | True | LEA_STACK | 0x00531229 | 8d4c2410 | lea ecx,[esp+0x10] | 0x10 | esp |
| 66 | 0x00531663 | 0 | True | LEA_STACK | 0x00531657 | 8d4c243c | lea ecx,[esp+0x3c] | 0x3c | esp |
| 67 | 0x005317bd | 0 | True | LEA_STACK | 0x005317b1 | 8d4c2404 | lea ecx,[esp+0x4] | 0x4 | esp |
| 68 | 0x00531839 | 0 | True | LEA_STACK | 0x0053182d | 8d4c2470 | lea ecx,[esp+0x70] | 0x70 | esp |
| 69 | 0x00531872 | 2 | True | LEA_STACK | 0x00531866 | 8d4c2470 | lea ecx,[esp+0x70] | 0x70 | esp |
| 70 | 0x00531898 | 0 | True | LEA_STACK | 0x0053188c | 8d4c2404 | lea ecx,[esp+0x4] | 0x4 | esp |
| 71 | 0x00533ee0 | 0 | True | LEA_STACK | 0x00533ed4 | 8d4c2468 | lea ecx,[esp+0x68] | 0x68 | esp |
| 72 | 0x00533f2d | 1 | True | LEA_STACK | 0x00533f21 | 8d4c2464 | lea ecx,[esp+0x64] | 0x64 | esp |
| 73 | 0x00535138 | 0 | True | LEA_STACK | 0x00535130 | 8d4c2454 | lea ecx,[esp+0x54] | 0x54 | esp |
| 74 | 0x005351d6 | 0 | True | LEA_STACK | 0x005351ce | 8d4c2454 | lea ecx,[esp+0x54] | 0x54 | esp |
| 75 | 0x005352ae | 0 | True | LEA_STACK | 0x005352a6 | 8d4c2454 | lea ecx,[esp+0x54] | 0x54 | esp |
| 76 | 0x00535374 | 0 | True | LEA_STACK | 0x00535366 | 8d8c24c0000000 | lea ecx,[esp+0xc0] | 0xc0 | esp |
| 77 | 0x005353bb | 0 | True | LEA_STACK | 0x005353ad | 8d8c24c0000000 | lea ecx,[esp+0xc0] | 0xc0 | esp |
| 78 | 0x00535a90 | 0 | True | MOV_REG | 0x00535a88 | 8bce | mov ecx,esi | - | - |
| 79 | 0x00537d66 | 0 | True | LEA_STACK | 0x00537d54 | 8d8c24b8000000 | lea ecx,[esp+0xb8] | 0xb8 | esp |
| 80 | 0x00537dbb | 0 | True | LEA_STACK | 0x00537daf | 8d4c244c | lea ecx,[esp+0x4c] | 0x4c | esp |
| 81 | 0x00538caf | 0 | True | LEA_STACK | 0x00538ca3 | 8d4c2400 | lea ecx,[esp+0x0] | 0x0 | esp |
| 82 | 0x00538d28 | 0 | True | LEA_STACK | 0x00538d1c | 8d4c2400 | lea ecx,[esp+0x0] | 0x0 | esp |
| 83 | 0x00538fba | 0 | True | LEA_STACK | 0x00538fb2 | 8d4c2418 | lea ecx,[esp+0x18] | 0x18 | esp |
| 84 | 0x00539032 | 0 | True | LEA_STACK | 0x0053902a | 8d4c2418 | lea ecx,[esp+0x18] | 0x18 | esp |
| 85 | 0x00546709 | 0 | True | LEA_STACK | 0x005466fb | 8d8c246c050000 | lea ecx,[esp+0x56c] | 0x56c | esp |
| 86 | 0x0054681b | 0 | True | LEA_STACK | 0x0054680d | 8d8c24d8050000 | lea ecx,[esp+0x5d8] | 0x5d8 | esp |
| 87 | 0x005468cb | 0 | True | LEA_STACK | 0x005468bd | 8d8c2494040000 | lea ecx,[esp+0x494] | 0x494 | esp |
| 88 | 0x005469af | 0 | True | LEA_STACK | 0x005469a1 | 8d8c2444060000 | lea ecx,[esp+0x644] | 0x644 | esp |
| 89 | 0x00546cf1 | 0 | True | LEA_STACK | 0x00546ce3 | 8d8c2400050000 | lea ecx,[esp+0x500] | 0x500 | esp |
| 90 | 0x00546d1e | 0 | True | LEA_STACK | 0x00546d10 | 8d8c24a8030000 | lea ecx,[esp+0x3a8] | 0x3a8 | esp |
| 91 | 0x00546d4b | 0 | True | LEA_STACK | 0x00546d3d | 8d8c2414020000 | lea ecx,[esp+0x214] | 0x214 | esp |
| 92 | 0x00546d78 | 0 | True | LEA_STACK | 0x00546d6a | 8d8c243c030000 | lea ecx,[esp+0x33c] | 0x33c | esp |
| 93 | 0x005470f9 | 0 | True | LEA_STACK | 0x005470ed | 8d4c240c | lea ecx,[esp+0xc] | 0xc | esp |
| 94 | 0x00559316 | 0 | True | LEA_STACK | 0x0055930a | 8d4c2438 | lea ecx,[esp+0x38] | 0x38 | esp |
| 95 | 0x0055965a | 0 | True | LEA_STACK | 0x0055964e | 8d4c2408 | lea ecx,[esp+0x8] | 0x8 | esp |
| 96 | 0x0055ced9 | 0 | True | LEA_STACK | 0x0055cecb | 8d8c2484000000 | lea ecx,[esp+0x84] | 0x84 | esp |
| 97 | 0x005962df | 0 | True | LEA_STACK | 0x005962d3 | 8d4c2444 | lea ecx,[esp+0x44] | 0x44 | esp |
| 98 | 0x005979e3 | 0 | True | LEA_STACK | 0x005979d7 | 8d4c2450 | lea ecx,[esp+0x50] | 0x50 | esp |
| 99 | 0x00597ce1 | 0 | True | LEA_STACK | 0x00597cd5 | 8d4c244c | lea ecx,[esp+0x4c] | 0x4c | esp |
| 100 | 0x00597d24 | 0 | True | LEA_STACK | 0x00597d18 | 8d4c244c | lea ecx,[esp+0x4c] | 0x4c | esp |
| 101 | 0x00597f20 | 0 | True | LEA_STACK | 0x00597f14 | 8d4c2450 | lea ecx,[esp+0x50] | 0x50 | esp |
| 102 | 0x00597f64 | 0 | True | LEA_STACK | 0x00597f58 | 8d4c244c | lea ecx,[esp+0x4c] | 0x4c | esp |
| 103 | 0x005b3e78 | 0 | True | LEA_STACK | 0x005b3e6c | 8d4c2438 | lea ecx,[esp+0x38] | 0x38 | esp |
| 104 | 0x005b4189 | 0 | True | LEA_STACK | 0x005b417d | 8d4c2420 | lea ecx,[esp+0x20] | 0x20 | esp |
| 105 | 0x005b4251 | 0 | True | LEA_STACK | 0x005b4245 | 8d4c2420 | lea ecx,[esp+0x20] | 0x20 | esp |
| 106 | 0x005b8bbd | 0 | True | LEA_STACK | 0x005b8bb1 | 8d4c2418 | lea ecx,[esp+0x18] | 0x18 | esp |
| 107 | 0x005b9ebb | 0 | True | LEA_STACK | 0x005b9eaf | 8d4c2410 | lea ecx,[esp+0x10] | 0x10 | esp |
| 108 | 0x005ba956 | 0 | True | LEA_STACK | 0x005ba944 | 8d8c2404010000 | lea ecx,[esp+0x104] | 0x104 | esp |
| 109 | 0x005bfb4f | 0 | True | LEA_STACK | 0x005bfb43 | 8d4c2444 | lea ecx,[esp+0x44] | 0x44 | esp |
| 110 | 0x005c070b | 0 | True | LEA_STACK | 0x005c06ff | 8d4c2414 | lea ecx,[esp+0x14] | 0x14 | esp |
| 111 | 0x005c0777 | 0 | True | LEA_STACK | 0x005c076b | 8d4c2414 | lea ecx,[esp+0x14] | 0x14 | esp |
| 112 | 0x005c13bc | 0 | True | LEA_STACK | 0x005c13b0 | 8d4c2444 | lea ecx,[esp+0x44] | 0x44 | esp |
| 113 | 0x005c1455 | 0 | True | LEA_STACK | 0x005c1449 | 8d4c244c | lea ecx,[esp+0x4c] | 0x4c | esp |
| 114 | 0x005cb5ec | 0 | True | LEA_STACK | 0x005cb5e0 | 8d4c2408 | lea ecx,[esp+0x8] | 0x8 | esp |
| 115 | 0x005cb6a8 | 0 | True | LEA_STACK | 0x005cb69c | 8d4c2408 | lea ecx,[esp+0x8] | 0x8 | esp |
| 116 | 0x005ccc04 | 0 | True | LEA_STACK | 0x005ccbf8 | 8d4c2410 | lea ecx,[esp+0x10] | 0x10 | esp |
| 117 | 0x005cce19 | 0 | True | LEA_STACK | 0x005cce0d | 8d4c2410 | lea ecx,[esp+0x10] | 0x10 | esp |
| 118 | 0x005ce617 | 0 | True | LEA_STACK | 0x005ce60b | 8d4c2428 | lea ecx,[esp+0x28] | 0x28 | esp |
| 119 | 0x005ce788 | 0 | True | LEA_STACK | 0x005ce77c | 8d4c2428 | lea ecx,[esp+0x28] | 0x28 | esp |
| 120 | 0x005cf0c7 | 0 | True | LEA_STACK | 0x005cf0bb | 8d4c2468 | lea ecx,[esp+0x68] | 0x68 | esp |
| 121 | 0x005cf3c9 | 0 | True | LEA_STACK | 0x005cf3bd | 8d4c2468 | lea ecx,[esp+0x68] | 0x68 | esp |
| 122 | 0x005cf5d8 | 0 | True | LEA_STACK | 0x005cf5cc | 8d4c2468 | lea ecx,[esp+0x68] | 0x68 | esp |
| 123 | 0x005d3062 | 0 | True | LEA_STACK | 0x005d3056 | 8d4c240c | lea ecx,[esp+0xc] | 0xc | esp |
| 124 | 0x005d30a9 | 0 | True | LEA_STACK | 0x005d309d | 8d4c240c | lea ecx,[esp+0xc] | 0xc | esp |
| 125 | 0x005d5c78 | 0 | True | LEA_STACK | 0x005d5c6c | 8d4c2410 | lea ecx,[esp+0x10] | 0x10 | esp |
| 126 | 0x005d6880 | 0 | True | LEA_STACK | 0x005d6874 | 8d4c240c | lea ecx,[esp+0xc] | 0xc | esp |
| 127 | 0x005d7cbb | 4 | True | LEA_STACK | 0x005d7ca9 | 8d8c24b0000000 | lea ecx,[esp+0xb0] | 0xb0 | esp |
| 128 | 0x005e53c9 | 0 | True | LEA_STACK | 0x005e53b7 | 8d8c24fc000000 | lea ecx,[esp+0xfc] | 0xfc | esp |
| 129 | 0x005e661a | 0 | True | LEA_STACK | 0x005e660e | 8d4c244c | lea ecx,[esp+0x4c] | 0x4c | esp |
| 130 | 0x005e66bc | 0 | True | LEA_STACK | 0x005e66b0 | 8d4c244c | lea ecx,[esp+0x4c] | 0x4c | esp |
| 131 | 0x005e7887 | 0 | True | LEA_STACK | 0x005e787b | 8d4c2440 | lea ecx,[esp+0x40] | 0x40 | esp |
| 132 | 0x005e7c73 | 0 | True | LEA_STACK | 0x005e7c67 | 8d4c2414 | lea ecx,[esp+0x14] | 0x14 | esp |
| 133 | 0x005e7e64 | 0 | True | LEA_STACK | 0x005e7e5c | 8d4c2418 | lea ecx,[esp+0x18] | 0x18 | esp |
| 134 | 0x005e7e9c | 0 | True | LEA_STACK | 0x005e7e94 | 8d4c2418 | lea ecx,[esp+0x18] | 0x18 | esp |
| 135 | 0x005f7cd3 | 1 | True | LEA_STACK | 0x005f7cc5 | 8d8c2480000000 | lea ecx,[esp+0x80] | 0x80 | esp |
| 136 | 0x005f7cf1 | 0 | True | LEA_STACK | 0x005f7ce9 | 8d4c2414 | lea ecx,[esp+0x14] | 0x14 | esp |
| 137 | 0x005f7d7b | 0 | True | LEA_STACK | 0x005f7d6d | 8d8c2480000000 | lea ecx,[esp+0x80] | 0x80 | esp |
| 138 | 0x005f7d99 | 0 | True | LEA_STACK | 0x005f7d95 | 8d4c2414 | lea ecx,[esp+0x14] | 0x14 | esp |
| 139 | 0x005f7e65 | 0 | True | LEA_STACK | 0x005f7e59 | 8d4c2414 | lea ecx,[esp+0x14] | 0x14 | esp |
| 140 | 0x005f7fb1 | 1 | True | LEA_STACK | 0x005f7fa3 | 8d8c2480000000 | lea ecx,[esp+0x80] | 0x80 | esp |
| 141 | 0x005f7fcf | 0 | True | LEA_STACK | 0x005f7fc7 | 8d4c2414 | lea ecx,[esp+0x14] | 0x14 | esp |
| 142 | 0x005f804d | 0 | True | LEA_STACK | 0x005f803f | 8d8c2480000000 | lea ecx,[esp+0x80] | 0x80 | esp |
| 143 | 0x005f806b | 0 | True | LEA_STACK | 0x005f8063 | 8d4c2414 | lea ecx,[esp+0x14] | 0x14 | esp |
| 144 | 0x005f826b | 0 | True | LEA_STACK | 0x005f825f | 8d4c2414 | lea ecx,[esp+0x14] | 0x14 | esp |
| 145 | 0x005f8455 | 1 | True | LEA_STACK | 0x005f8443 | 8d8c2480000000 | lea ecx,[esp+0x80] | 0x80 | esp |
| 146 | 0x005f847b | 0 | True | LEA_STACK | 0x005f846f | 8d4c2414 | lea ecx,[esp+0x14] | 0x14 | esp |
| 147 | 0x005f8615 | 1 | True | LEA_STACK | 0x005f8603 | 8d8c2480000000 | lea ecx,[esp+0x80] | 0x80 | esp |
| 148 | 0x005f8819 | 1 | True | LEA_STACK | 0x005f8807 | 8d8c2480000000 | lea ecx,[esp+0x80] | 0x80 | esp |
| 149 | 0x005f883f | 0 | True | LEA_STACK | 0x005f883b | 8d4c2414 | lea ecx,[esp+0x14] | 0x14 | esp |
| 150 | 0x005f8a35 | 1 | True | LEA_STACK | 0x005f8a23 | 8d8c2480000000 | lea ecx,[esp+0x80] | 0x80 | esp |
| 151 | 0x005f8a5b | 0 | True | LEA_STACK | 0x005f8a4f | 8d4c2414 | lea ecx,[esp+0x14] | 0x14 | esp |
| 152 | 0x005f8ccb | 0 | True | LEA_STACK | 0x005f8cb9 | 8d8c24f0010000 | lea ecx,[esp+0x1f0] | 0x1f0 | esp |
| 153 | 0x005f8e8d | 0 | True | LEA_STACK | 0x005f8e81 | 8d4c2410 | lea ecx,[esp+0x10] | 0x10 | esp |
| 154 | 0x005f8ff7 | 0 | True | LEA_STACK | 0x005f8feb | 8d4c2410 | lea ecx,[esp+0x10] | 0x10 | esp |
| 155 | 0x005f9025 | 0 | True | LEA_STACK | 0x005f901d | 8d4c247c | lea ecx,[esp+0x7c] | 0x7c | esp |
| 156 | 0x005f9052 | 0 | True | LEA_STACK | 0x005f9044 | 8d8c24e8000000 | lea ecx,[esp+0xe8] | 0xe8 | esp |
| 157 | 0x005fb038 | 0 | True | LEA_STACK | 0x005fb02c | 8d4c2404 | lea ecx,[esp+0x4] | 0x4 | esp |
| 158 | 0x005fba6f | 0 | True | LEA_STACK | 0x005fba63 | 8d4c241c | lea ecx,[esp+0x1c] | 0x1c | esp |
| 159 | 0x005feee5 | 0 | True | LEA_STACK | 0x005feed9 | 8d4c2408 | lea ecx,[esp+0x8] | 0x8 | esp |
| 160 | 0x00641e9b | 0 | True | LEA_STACK | 0x00641e8f | 8d4c240c | lea ecx,[esp+0xc] | 0xc | esp |
| 161 | 0x00641ed0 | 0 | True | LEA_STACK | 0x00641ec4 | 8d4c2408 | lea ecx,[esp+0x8] | 0x8 | esp |
| 162 | 0x0064202c | 0 | True | LEA_STACK | 0x00642020 | 8d4c2434 | lea ecx,[esp+0x34] | 0x34 | esp |
| 163 | 0x0064210c | 0 | True | LEA_STACK | 0x00642100 | 8d4c2434 | lea ecx,[esp+0x34] | 0x34 | esp |
| 164 | 0x0065f6f6 | 0 | True | LEA_STACK | 0x0065f6ea | 8d4c2468 | lea ecx,[esp+0x68] | 0x68 | esp |
| 165 | 0x00668bd6 | 0 | True | LEA_STACK | 0x00668bca | 8d4c2474 | lea ecx,[esp+0x74] | 0x74 | esp |
| 166 | 0x00679d71 | 0 | True | LEA_STACK | 0x00679d65 | 8d4c245c | lea ecx,[esp+0x5c] | 0x5c | esp |
| 167 | 0x00679e80 | 0 | True | LEA_STACK | 0x00679e74 | 8d4c2468 | lea ecx,[esp+0x68] | 0x68 | esp |
| 168 | 0x00679f37 | 1 | True | LEA_STACK | 0x00679f2b | 8d4c2400 | lea ecx,[esp+0x0] | 0x0 | esp |
| 169 | 0x00683ce9 | 0 | True | LEA_STACK | 0x00683cdd | 8d4c2474 | lea ecx,[esp+0x74] | 0x74 | esp |
| 170 | 0x006867fb | 0 | True | LEA_STACK | 0x006867ef | 8d4c2468 | lea ecx,[esp+0x68] | 0x68 | esp |
| 171 | 0x00686873 | 0 | True | LEA_STACK | 0x00686867 | 8d4c2470 | lea ecx,[esp+0x70] | 0x70 | esp |
| 172 | 0x006875d6 | 1 | True | LEA_STACK | 0x006875c4 | 8d8c2484000000 | lea ecx,[esp+0x84] | 0x84 | esp |
| 173 | 0x00687909 | 0 | True | LEA_STACK | 0x006878f7 | 8d8c2484000000 | lea ecx,[esp+0x84] | 0x84 | esp |
| 174 | 0x00687cb9 | 1 | True | LEA_STACK | 0x00687ca7 | 8d8c2484000000 | lea ecx,[esp+0x84] | 0x84 | esp |
| 175 | 0x00687d6c | 0 | True | LEA_STACK | 0x00687d60 | 8d4c246c | lea ecx,[esp+0x6c] | 0x6c | esp |
| 176 | 0x00687db9 | 0 | True | LEA_STACK | 0x00687dad | 8d4c246c | lea ecx,[esp+0x6c] | 0x6c | esp |
| 177 | 0x0068eb7e | 0 | True | LEA_STACK | 0x0068eb72 | 8d4c2464 | lea ecx,[esp+0x64] | 0x64 | esp |
| 178 | 0x00690795 | 0 | True | LEA_STACK | 0x00690789 | 8d4c2400 | lea ecx,[esp+0x0] | 0x0 | esp |
| 179 | 0x00690aae | 0 | True | LEA_STACK | 0x00690aa2 | 8d4c2408 | lea ecx,[esp+0x8] | 0x8 | esp |
| 180 | 0x00690b7e | 0 | True | LEA_STACK | 0x00690b72 | 8d4c2408 | lea ecx,[esp+0x8] | 0x8 | esp |
| 181 | 0x006947d7 | 0 | True | LEA_STACK | 0x006947cb | 8d4c2444 | lea ecx,[esp+0x44] | 0x44 | esp |
| 182 | 0x00694af5 | 0 | True | LEA_STACK | 0x00694ae9 | 8d4c2444 | lea ecx,[esp+0x44] | 0x44 | esp |
| 183 | 0x006951cf | 0 | True | LEA_STACK | 0x006951c3 | 8d4c2444 | lea ecx,[esp+0x44] | 0x44 | esp |
| 184 | 0x006953ea | 0 | True | LEA_STACK | 0x006953de | 8d4c2460 | lea ecx,[esp+0x60] | 0x60 | esp |
| 185 | 0x0069543d | 3 | True | LEA_STACK | 0x00695431 | 8d4c2460 | lea ecx,[esp+0x60] | 0x60 | esp |
| 186 | 0x006954ab | 0 | True | LEA_STACK | 0x0069549f | 8d4c2460 | lea ecx,[esp+0x60] | 0x60 | esp |
| 187 | 0x00697a4d | 0 | True | MOV_REG | 0x00697a45 | 8bcf | mov ecx,edi | - | - |
| 188 | 0x00698c99 | 0 | True | LEA_STACK | 0x00698c8d | 8d4c2418 | lea ecx,[esp+0x18] | 0x18 | esp |
| 189 | 0x0069996b | 0 | True | LEA_STACK | 0x0069995f | 8d4c2420 | lea ecx,[esp+0x20] | 0x20 | esp |
| 190 | 0x0069a1d2 | 0 | True | LEA_STACK | 0x0069a1c6 | 8d4c246c | lea ecx,[esp+0x6c] | 0x6c | esp |
| 191 | 0x0069a95e | 0 | True | LEA_STACK | 0x0069a952 | 8d4c2450 | lea ecx,[esp+0x50] | 0x50 | esp |
| 192 | 0x0069e0e9 | 0 | True | LEA_STACK | 0x0069e0dd | 8d4c2404 | lea ecx,[esp+0x4] | 0x4 | esp |
| 193 | 0x0069e4e9 | 0 | True | LEA_STACK | 0x0069e4dd | 8d4c2408 | lea ecx,[esp+0x8] | 0x8 | esp |
| 194 | 0x0069e6f3 | 0 | True | LEA_STACK | 0x0069e6e7 | 8d4c2414 | lea ecx,[esp+0x14] | 0x14 | esp |
| 195 | 0x0069e729 | 0 | True | LEA_STACK | 0x0069e71d | 8d4c240c | lea ecx,[esp+0xc] | 0xc | esp |
| 196 | 0x0069e799 | 0 | True | LEA_STACK | 0x0069e78d | 8d4c2404 | lea ecx,[esp+0x4] | 0x4 | esp |
| 197 | 0x006b5526 | 0 | True | LEA_STACK | 0x006b551a | 8d4c240c | lea ecx,[esp+0xc] | 0xc | esp |
| 198 | 0x006b9d88 | 0 | True | LEA_STACK | 0x006b9d7c | 8d4c2448 | lea ecx,[esp+0x48] | 0x48 | esp |
| 199 | 0x006ba102 | 0 | True | LEA_STACK | 0x006ba0f6 | 8d4c2448 | lea ecx,[esp+0x48] | 0x48 | esp |
| 200 | 0x006c9c06 | 0 | True | LEA_STACK | 0x006c9bfa | 8d4c2420 | lea ecx,[esp+0x20] | 0x20 | esp |
| 201 | 0x006c9c4b | 0 | True | LEA_STACK | 0x006c9c3f | 8d4c2420 | lea ecx,[esp+0x20] | 0x20 | esp |
| 202 | 0x0071dd5e | 0 | True | LEA_STACK | 0x0071dd52 | 8d4c2410 | lea ecx,[esp+0x10] | 0x10 | esp |
| 203 | 0x0072091d | 0 | True | LEA_STACK | 0x00720911 | 8d4c2438 | lea ecx,[esp+0x38] | 0x38 | esp |
| 204 | 0x0072af02 | 0 | True | LEA_STACK | 0x0072aef6 | 8d4c2414 | lea ecx,[esp+0x14] | 0x14 | esp |
| 205 | 0x007347fc | 0 | True | LEA_STACK | 0x007347f0 | 8d4c2420 | lea ecx,[esp+0x20] | 0x20 | esp |
| 206 | 0x00734942 | 0 | True | LEA_STACK | 0x00734936 | 8d4c2420 | lea ecx,[esp+0x20] | 0x20 | esp |
| 207 | 0x00734cd4 | 0 | True | LEA_STACK | 0x00734cc8 | 8d4c2428 | lea ecx,[esp+0x28] | 0x28 | esp |
| 208 | 0x00734d10 | 1 | True | LEA_STACK | 0x00734d04 | 8d4c2428 | lea ecx,[esp+0x28] | 0x28 | esp |
| 209 | 0x0074b602 | 0 | True | LEA_STACK | 0x0074b5f6 | 8d4c2418 | lea ecx,[esp+0x18] | 0x18 | esp |
| 210 | 0x00759538 | 0 | True | MOV_REG | 0x00759530 | 8bce | mov ecx,esi | - | - |
| 211 | 0x00764afb | 0 | True | LEA_STACK | 0x00764aef | 8d4c244c | lea ecx,[esp+0x4c] | 0x4c | esp |
| 212 | 0x00764b17 | 0 | True | LEA_STACK | 0x00764b0b | 8d4c244c | lea ecx,[esp+0x4c] | 0x4c | esp |
| 213 | 0x00764f16 | 0 | True | LEA_STACK | 0x00764f0a | 8d4c2474 | lea ecx,[esp+0x74] | 0x74 | esp |
| 214 | 0x007650f1 | 0 | True | LEA_STACK | 0x007650e5 | 8d4c2458 | lea ecx,[esp+0x58] | 0x58 | esp |
| 215 | 0x007651a6 | 0 | True | LEA_STACK | 0x00765194 | 8d8c24b0000000 | lea ecx,[esp+0xb0] | 0xb0 | esp |
| 216 | 0x007652a2 | 0 | True | LEA_STACK | 0x00765296 | 8d4c2454 | lea ecx,[esp+0x54] | 0x54 | esp |
| 217 | 0x00765361 | 0 | True | LEA_STACK | 0x0076534f | 8d8c24ac000000 | lea ecx,[esp+0xac] | 0xac | esp |
| 218 | 0x007654f1 | 0 | True | LEA_STACK | 0x007654e5 | 8d4c244c | lea ecx,[esp+0x4c] | 0x4c | esp |
| 219 | 0x00765566 | 0 | True | LEA_STACK | 0x00765554 | 8d8c24a4000000 | lea ecx,[esp+0xa4] | 0xa4 | esp |
| 220 | 0x007655f2 | 0 | True | LEA_STACK | 0x007655e6 | 8d4c2400 | lea ecx,[esp+0x0] | 0x0 | esp |
| 221 | 0x00768f1a | 0 | True | LEA_STACK | 0x00768f0e | 8d4c2468 | lea ecx,[esp+0x68] | 0x68 | esp |
| 222 | 0x00769118 | 0 | True | LEA_STACK | 0x0076910c | 8d4c242c | lea ecx,[esp+0x2c] | 0x2c | esp |
| 223 | 0x0076c6be | 0 | True | LEA_STACK | 0x0076c6b2 | 8d4c2468 | lea ecx,[esp+0x68] | 0x68 | esp |
| 224 | 0x0076d75d | 0 | True | LEA_STACK | 0x0076d751 | 8d4c2474 | lea ecx,[esp+0x74] | 0x74 | esp |
| 225 | 0x0076fc40 | 0 | True | LEA_STACK | 0x0076fc34 | 8d4c2410 | lea ecx,[esp+0x10] | 0x10 | esp |
| 226 | 0x0076fd00 | 0 | True | LEA_STACK | 0x0076fcf4 | 8d4c2410 | lea ecx,[esp+0x10] | 0x10 | esp |
| 227 | 0x00778485 | 0 | True | LEA_STACK | 0x00778479 | 8d4c2444 | lea ecx,[esp+0x44] | 0x44 | esp |
| 228 | 0x007789e7 | 0 | True | LEA_STACK | 0x007789db | 8d4c2468 | lea ecx,[esp+0x68] | 0x68 | esp |
| 229 | 0x00778aaa | 0 | True | LEA_STACK | 0x00778a98 | 8d8c2484000000 | lea ecx,[esp+0x84] | 0x84 | esp |
| 230 | 0x00778b8e | 0 | True | LEA_STACK | 0x00778b7c | 8d8c2484000000 | lea ecx,[esp+0x84] | 0x84 | esp |
| 231 | 0x00778f1a | 0 | True | LEA_STACK | 0x00778f08 | 8d8c2488000000 | lea ecx,[esp+0x88] | 0x88 | esp |
| 232 | 0x00779761 | 0 | True | LEA_STACK | 0x00779755 | 8d4c2444 | lea ecx,[esp+0x44] | 0x44 | esp |
| 233 | 0x00779817 | 0 | True | LEA_STACK | 0x0077980b | 8d4c2444 | lea ecx,[esp+0x44] | 0x44 | esp |
| 234 | 0x00779931 | 0 | True | LEA_STACK | 0x00779925 | 8d4c2448 | lea ecx,[esp+0x48] | 0x48 | esp |
| 235 | 0x00779971 | 0 | True | LEA_STACK | 0x00779965 | 8d4c2444 | lea ecx,[esp+0x44] | 0x44 | esp |
| 236 | 0x00779a27 | 0 | True | LEA_STACK | 0x00779a1b | 8d4c2444 | lea ecx,[esp+0x44] | 0x44 | esp |
| 237 | 0x00779b41 | 0 | True | LEA_STACK | 0x00779b35 | 8d4c2448 | lea ecx,[esp+0x48] | 0x48 | esp |
| 238 | 0x00779c7e | 0 | True | LEA_STACK | 0x00779c72 | 8d4c2454 | lea ecx,[esp+0x54] | 0x54 | esp |
| 239 | 0x00779dbf | 0 | True | LEA_STACK | 0x00779db3 | 8d4c2450 | lea ecx,[esp+0x50] | 0x50 | esp |
| 240 | 0x00779efe | 3 | True | LEA_STACK | 0x00779ef2 | 8d4c2454 | lea ecx,[esp+0x54] | 0x54 | esp |
| 241 | 0x0077a03f | 0 | True | LEA_STACK | 0x0077a033 | 8d4c2450 | lea ecx,[esp+0x50] | 0x50 | esp |
| 242 | 0x0077a47f | 0 | True | LEA_STACK | 0x0077a473 | 8d4c245c | lea ecx,[esp+0x5c] | 0x5c | esp |
| 243 | 0x007883a4 | 0 | True | LEA_STACK | 0x00788392 | 8d8c2408010000 | lea ecx,[esp+0x108] | 0x108 | esp |
| 244 | 0x007af9eb | 0 | True | LEA_STACK | 0x007af9df | 8d4c2428 | lea ecx,[esp+0x28] | 0x28 | esp |
| 245 | 0x007afca0 | 0 | True | LEA_STACK | 0x007afc94 | 8d4c2430 | lea ecx,[esp+0x30] | 0x30 | esp |
| 246 | 0x007afd0d | 0 | True | LEA_STACK | 0x007afd01 | 8d4c2430 | lea ecx,[esp+0x30] | 0x30 | esp |
| 247 | 0x007afd7a | 0 | True | LEA_STACK | 0x007afd6e | 8d4c2430 | lea ecx,[esp+0x30] | 0x30 | esp |
| 248 | 0x007afea9 | 0 | True | LEA_STACK | 0x007afe9d | 8d4c2430 | lea ecx,[esp+0x30] | 0x30 | esp |
| 249 | 0x007b04ef | 0 | True | LEA_STACK | 0x007b04e3 | 8d4c2408 | lea ecx,[esp+0x8] | 0x8 | esp |
| 250 | 0x007b0538 | 0 | True | LEA_STACK | 0x007b052c | 8d4c2408 | lea ecx,[esp+0x8] | 0x8 | esp |
| 251 | 0x007b0581 | 0 | True | LEA_STACK | 0x007b0575 | 8d4c2408 | lea ecx,[esp+0x8] | 0x8 | esp |

## 7. H1/H2/H3 结论与仍缺证据

- 实测：LEA_STACK=246/251=98.0%；disp 取值数=61；最高3种占比=22.4%
- **判定：H2 支持（disp 分散；区段内局部聚集 + 跨区段复用并存，支持多个栈槽模板/对象族共享该虚方法）**
- 区段维度：含 LEA 的区段 94 个，平均 1.77 种 disp/区段；区段内局部聚集（如 0x530000=9×disp 0x10、0x7b0000=3×disp 0x8）与跨区段复用（12 种 disp 出现在 >=5 个区段）并存 —— 否证 H1「同一 disp + 同一帧布局」，也不支持「按区段严格分组的少量对象族」。

- **仍缺证据 / 边界**：
  - 函数入口为向前 0x600 内标准序言 + 线性可达 callVA 的启发式定位；实测仅 1/251 命中标准序言（0x004b6cef），其余 250 点无标准帧证据 —— 帧维度本身落入 H3「多数调用者无标准帧」，无法用帧布局归并对象族。
  - lea ecx,[esp+disp] 的 disp 是相对当前 esp 的偏移；esp 在 call 前受 push/sub 动态影响，disp 相同不代表运行时地址相同，更不代表同一对象身份。
  - 未做跨 basic block 数据流/对象身份归并；4 个 MOV_REG 与 1 个 CALLRET 未纳入 disp 模板。
  - 禁止把 disp 数据等价升格为函数指针或符号/类名语义；本结论仅为静态模板分型。

## 8. 正反控汇总（复列）

- 正控 0x00431b80：251（期望 251，匹配 `True`）
- 反控错锚 0x00431b7f：0（期望 0，匹配 `True`）
- 反控虚构 0x0065ca70：0（非目标，匹配 `True`）
- sha256 匹配：`True`

## 9. 轮次与耗时（供主会话回填）

- 实际轮次：22（任务2431实派 max_turns=80）
- 脚本实测耗时：3.58s
- OVERTIME：no OVERTIME

