# S494-R494-B · 0x4d08b0 唯一直接调用者 0x6c5fcc 的上层对象来源与 ecx 链

- 角色 executor / family hy4 / 纯 t628 静态取证，未启动 gamemd.exe、未注入。
- 产物：`forensic.py`（一次性脚本）、`evidence.json`（全部明细）、`forensic_stdout.txt`（一次运行完整输出）。
- 方法说明（与调度卡的一处必要偏离）：卡要求"全 .text 用 64KB 分块 disasm_lite 扫描"统计 E8 调用者。实测该方法在本二进制上会漏掉 0x6c5fcc 及正控中的多个调用（lite 扫得 55424 个 call，0x6c5fcc 入站 0、正控 33/36/41/30/375/57）。改用 R492/R493 一致口径：对全 .text 逐字节枚举 `E8 rel32` 并对每个 5 字节命中单独 detail 校验（全段不开启 detail），得到 81715 个直接 call，六个正控分别 48/44/54/42/435/58，与 R492/R493 完全一致。两种口径的地址数都留在 evidence 中。

## 1. 身份与八站点锚点

- `gamemd.exe` sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`，size 4825360，ImageBase 0x400000，5 个节；`.text` VA 0x401000，raw_size 0x3e0000。
- 八个安装站点（R492/R493 一致）：0x4d088d / 0x4d0909 / 0x4d0a06 / 0x4d0cb2 / 0x4d0fa5 / 0x4d140e / 0x4d1663 / 0x4d255c，8/8 通过 disp0=0x7e8b38、disp4=0x7e8b1c 字节锚点（esi 型 `c7 06 … c7 46 04 …` 与 edi 型 `c7 07 … c7 47 04 …`）；站点 +1/+2 shift 计数均为 0。
- 全 .text 64KiB 分块 62 块，disasm_lite 解码地址 1150117；原始 E8 rel32 命中 81715 个，逐命中 5 字节 detail 校验 bad=0。

## 2. 调用链与上层

- 0x4d08b0 的直接 E8 入站：**1 个，0x6c5fcc**（`e8 df a8 e0 ff` @ 0x6c5fcc）。错锚 0x4d08b1 / 0x4d08b2 入站均为 0。
- 0x6c5fcc 的直接 E8 入站：**0 个**；上层一层调用者清单为空。错锚 0x6c5fcd / 0x6c5fce / 0xdeadbeef 入站均为 0。
- 正控（六个全部非零，满足至少 5 个）：0x410170=48、0x4101c0=44、0x410320=54、0x410380=42、0x565730=435、0x6d2790=58。

## 3. 0x6c5fcc 函数体与 this 传递

严格函数边界：入口 0x6c5fcc，首个 ret 0x6c5fde，函数体 19 字节、8 条指令（另在 `context_128_bytes` 记录 128 字节上下文，70 条）：

| 地址 | 字节 | 文本 |
|---|---|---|
| 0x6c5fcc | e8 df a8 e0 ff | call 0x4d08b0 |
| 0x6c5fd1 | 8b f0 | mov esi, eax |
| 0x6c5fd3 | 85 f6 | test esi, esi |
| 0x6c5fd5 | 75 0a | jne 0x6c5fe1 |
| 0x6c5fd7 | 5f | pop edi |
| 0x6c5fd8 | b8 0e 00 07 80 | mov eax, 0x8007000e |
| 0x6c5fdd | 5e | pop esi |
| 0x6c5fde | c2 10 00 | ret 0x10 |

- **0x6c5fcc 在 call 之前没有写 ecx**：它把入参 ecx 原样作为 this 透传给 0x4d08b0；返回后只用 eax 做判空。函数体内无 esi/edi 基址对象加载、无 vtable 常量写入、无全局地址载入 ecx、无分配调用、无清零循环。
- 该 this 的直接来源在上层函数：0x6c5f90 起的函数内有 `push 0x78; call 0x7c8e17; add esp,4; test eax,eax; je …; mov ecx,eax; call 0x6c5fcc`（分配调用位于 call 0x6c5fcc 之前 14 字节）。这是"至少一个实例由 0x7c8e17 分配后经 ecx 传入"的静态证据。

## 4. 0x4d08b0 函数体

- 入口 0x4d08b0，首个 ret 0x4d0978，函数体 201 字节、59 条指令。
- this 来源：入口 `mov esi, ecx`（0x4d08b5），随后以 esi 为基址写对象字段；对 [esi+disp] 的写共 26 条，覆盖 +0x0/+4/+8/+0xc … +0x74。
- 写表常量位置：`mov dword ptr [esi], 0x7e8b38` @ 0x4d0909、`mov dword ptr [esi+4], 0x7e8b1c` @ 0x4d090f；原始函数体字节含 0x7e8b38 与 0x7e8b1c，不含 0x7e8bc0。
- 函数内 call 目标：`call 0x410170` @ 0x4d08b3，以及间接 `ff 50 08` @ 0x4d0956；无已知分配调用。
- 函数内有 4 处全局地址写 ecx（0x8b3d18 / 0x8b3d10 / 0x8b3d20 / 0x8b3d14），但这些发生在 0x4d0909/0x4d090f 写表之后，且写入的是 ecx 而非 this 基址 esi，不构成"0x6c5fcc 的对象来自全局"的证据。

## 5. H1/H2/H3 判定

- **H1 共享对象：NOT_PROVEN。** 0x4d08b0 只有一个直接调用者；0x6c5fcc 严格函数体无全局地址载入 ecx，也无共享寄存器基址的多次调用；0x6c5fcc 的 E8 入站为 0，看不到"汇聚到共享工厂"的直接边。
- **H2 独立构造：PARTIALLY_SUPPORTED。** 上层函数 0x6c5f90 在调用 0x6c5fcc 前 14 字节调用 0x7c8e17 并把返回值放入 ecx，构成一个实例的新建证据；但 0x6c5fcc 全 .text E8 入站为 0，静态上观察不到第二个直接调用点，不能推广为"八个独立构造"。
- **H3 静态不足：PREFERRED。** this 经上层 ecx 透传，0x6c5fcc 没有自己的分配/构造序列；间接调用者不进入 E8 计数，无法静态确认运行期对象身份，也不能用"无分配调用"证明共享。

仍缺证据：
1. 运行期 trace 或类型分析，确认 0x6c5fcc 处 ecx 的具体对象身份；
2. 间接调用者来源（0x6c5fcc 的 E8 入站为 0，可能经函数指针调用）；
3. 证明 0x6c5fbe 的 0x7c8e17 是唯一构造源，或找到其余七个站点的对应上层构造点。

## 6. 自测

18/18 通过、0 失败：exe sha256/size/ImageBase 与 R493 一致；8/8 站点锚点；62 块；E8 opcode 校验 bad=0；0x6c5fcc 上下文 ≥128B；0x4d08b0 ret 已解码；唯一直接调用者；正控六个全部非零；错锚 +1/+2、末字节 01、deadbeef、站点 shift 全 0。

未修改 EXE、FACT_INDEX、check_disc.py 或任何判据；未触碰 R14_COMMON / LEAD_LOCK / LEDGER / STATUS_BOARD / BOARD_ARCHIVE。
