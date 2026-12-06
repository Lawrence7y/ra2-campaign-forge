# S459-R459-B 独立检验结论（HY4-free，卡 B）

## 实测口径
- 目标：`ra2bench/gamemd.exe`，SHA-256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`，长度 4,825,360，ImageBase `0x400000`。
- 全部数字由一条合并脚本一次取证（并补一条“导入描述符决定性”复算），原始输出见 `cardB_evidence.txt`（未沿用 R458 任一侧结论）。
- 一次取证纪律：局部窗口 detail + `.text` disasm_lite 分块，未整段 detail，未启动 EXE。

## 争议 1：0x7D0A20 是否为 HeapAlloc 包装（H1）？
**结论：H1 被否定，支持 H2（独立逻辑，`memcpy` 风格拷贝函数）。**

- 函数体 `0x7D0A20..0x7D0B7E`：局部 16B 切片 detail 与连续线性解码两种口径一致——**call 指令数 = 0**，E8 直接调用数 = 0。入口 `55 8b ec 57 56`；首 ret `0x7D0B7E: c3`。
- 返回 EAX 数据流：ret 前最后一次 EAX 写 = `0x7D0B78: 8b4508 mov eax, dword ptr [ebp+8]`（即第一个栈参数/目标指针回装），其后为 `pop esi / pop edi / leave / ret`。这不是任何 E8 返回值，故 H1 的“唯一分配调用返回值原样保留”前提不成立。
- 函数体含 `rep movsd`、跳转表 `jmp dword ptr [edx*4 + 0x7d0b68]` 与逐字节拷贝尾块，是典型编译器生成的 `memcpy`/块拷贝实现；EAX 多次被 `mov/add/and/lea` 与内存加载改写。
- 全镜像 E8 相对调用扫描：对 `0x7D0A20` 的直接调用共 **3** 处：`0x7D1013`、`0x7D48B1`、`0x7D5EDC`（caller 处 cdecl 三参数清栈 `add esp,0xc` 与卡 A 观察一致，但目标并非堆 API）。

## 争议 2：0x7E1278 到底是不是 HeapAlloc？
**结论：导入表证实（卡 A 审计侧的“仅 xyr.dll 一项”断言被证伪；主会话 DLL 遍历方向正确但需以下精确复算）。**

- 决定性证据（独立于双方重测）：KERNEL32.dll 导入描述符 `FirstThunk(RVA)=0x3E10D0`，HeapAlloc 是该 DLL 第 **106** 个导入项：
  `0x3E10D0 + 106*4 = 0x3E1278` → VA `0x400000 + 0x3E1278 = 0x7E1278`。
- INT 表项 `@0x793150 + 106*4` = `22 45 79 00`（hint/name RVA `0x794522`），该处字节 `99 01 48 65 61 70 41 6c 6c 6f 63 00` = hint `0x0199` + ASCII `"HeapAlloc"`。
- 导入目录共 16 个 DLL、372 项；`xyr.dll` 确实只有 1 个 ordinal 项，但同时存在完整的 KERNEL32 表。DELAY IMPORT 与 BOUND IMPORT 均不存在。
- `.rdata 0x7E1270..0x7E1280` 原始槽值：`1e 10 41 00 7c 0c 41 00 70 0c 41 00 64 0c 41 00`。`0x7E1278` 磁盘值 `0x00410C70` 是旧预绑定值，加载时由 loader 依据 INT 重写；静态归属仍由描述符+INT 严格证明。
- `ff 15 78 12 7e 00`（`call [0x7E1278]`）全镜像/`.text` 命中均 **5** 处：`0x7C94B3`、`0x7CF78C`、`0x7CFE78`、`0x7D0FFA`、`0x7D33C9`，逐点反汇编均为 `call dword ptr [0x7e1278]`。错锚 `ff 15 79 12 7e 00` 计数 0，`deadbeef` 计数 0。

## 正反控
- 入口 `0x7D0A20: 55 8b ec...`、首 ret `0x7D0B7E: c3` 与错锚 VA+1 字节均已在 `cardB_evidence.txt §[1]` 实测记录。
- <REDACTED_BY_USER>：`0x7D0A20` 函数体内 0 个 call/E8；错锚与反控均为 0；两项争议各自独立复算完毕。

## 仍缺证据 / 边界
- 本卡为纯静态检验；堆分配运行时行为需动态采样才能确认（本机不得启动 gamemd.exe，需派发 `win-main`）。
- 静态可确定：0x7D0A20 不是 HeapAlloc 包装；0x7E1278 是 KERNEL32!HeapAlloc 的 IAT 槽。禁止把数据等价升格为函数指针语义（例如把 `0x410C70` 磁盘槽值当作运行时目标）。

轮次记录：调度卡申请 80 轮；实际使用约 12 轮（含修正与复核）。OVERTIME：否。
