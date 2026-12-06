# R478 执行卡 A 取证摘要（KERNEL32!WaitForMultipleObjects 调用链）

- **目标文件**：`ra2bench/gamemd.exe`，大小 4,825,360 字节，SHA-256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- **复现方式**：`python3 _r478/cardA_forensic.py`（自测断言全部通过，退出码 0）
- **完整证据**：`_r478/cardA_evidence.txt`（819 行，脚本完整 stdout）

## 1. 导入表与 IAT 核验（背景口径独立复算）

- ImageBase = `0x400000`，`.text` VA 范围 `[0x401000, 0x7E038D)`，原始范围 `[0x1000, 0x3E1000)`。
- KERNEL32.dll 导入描述符：OFT RVA `0x793150`（位于 `.detour`），FirstThunk RVA `0x3E10D0`。
- `WaitForMultipleObjects` 位于 **idx 27**，从 OFT[27] 指向的 IMAGE_IMPORT_BY_NAME 原始字节读回：**hint = 0x2CC，name = "WaitForMultipleObjects"**（原始字节 `cc0257616974466f724d756c7469706c654f626a6563747300`）。
- IAT VA = `IB + 0x3E10D0 + 27*4 = 0x7E113C`。FT[27] 原始槽值为 `0x40FDD8`（VA 形式，VA-IB=`0xFDD8`；`IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT=0`，非 PE 绑定导入表）；这是已预解析的槽，不用于推导 IAT VA。负控 idx26 `GetTickCount` / idx28 `lstrcpyA` 与正控 idx107 `HeapFree` 均已读回名字/hint/FT 槽。
- **正反控**：anchor+1/+2、末字节 01、deadbeef 在 `.text` 内均为 0；`HeapFree`/`GetTickCount`/`lstrcpyA` 的非目标 IAT 裸锚均有真实 `.text` 命中（正控通过）。

## 2. 裸锚与线性扫描集合闭合

- 裸锚 `ff153c117e00` 在 `.text` 内 **3 处**命中：`0x664639`、`0x787E21`、`0x787F23`（文件偏移 = RVA，段归属 `.text`）。
- 分块多起点 `disasm_lite`（每块 ≤64KB，6 种起点偏移 + 每个裸锚前 256 字节的定向 resync）枚举 `ff15 [0x7E113C]` 间接调用站点：得到同一集合 `{0x664639, 0x787E21, 0x787F23}`。
- **集合差**：`disasm − raw = 0`，`raw − disasm = 0`。过程中观测到对齐起点在 `~0x66301c` 被 HLT 提前截断（与背景所述 `0x46F5A0` HLT 同类），定向 resync 起点已覆盖该站点。

## 3. 逐站点 detail 解码结果

| 站点 | call 机器码 | 调用后首个 EAX 读取 | WAIT_TIMEOUT(0x102) 判定 | 分支去向 |
|---|---|---|---|---|
| `0x664639` | `ff153c117e00` | `0x66463F cmp eax,0x102` | `cmp eax,0x102` | `jne 0x6646A2` |
| `0x787E21` | `ff153c117e00` | `0x787E27 mov ebx,eax` | `0x787E29 cmp ebx,0x102` | `jne 0x787F37` |
| `0x787F23` | `ff153c117e00` | `0x787F29 mov ebx,eax` | `0x787F2B cmp ebx,0x102` | `je 0x787E35` |

- **入栈参数（cdecl 右→左，故时间序 = [bWaitAll, dwMilliseconds, lpHandles, nCount]）**：
  - `0x664639`：最后 4 次 push = `[ecx, 0, esi, 1]` → bWaitAll=ecx、dwMilliseconds=0、lpHandles=esi、nCount=1。
  - `0x787E21` / `0x787F23`：最后 4 次 push = `[0x14, 0, 0xB73684, 0x12]` → bWaitAll=0x14（非零/TRUE）、dwMilliseconds=0、lpHandles=0xB73684、nCount=0x12(18)。
  - **调度卡提示的“bWaitAll=1、dwMilliseconds=0x12”未被字节证实**：实测 `0x12` 是 nCount，dwMilliseconds 实测为 0；`bWaitAll=1` 仅在 `0x664639` 处以 `nCount=1` 出现（非 bWaitAll 常量 1）。
- **函数边界与 E8 交叉引用**：
  - `0x664639` 前向终止器 `0x664651 ret 8`；前驱 ret/int3 对齐边界 `0x664610` 有 **4 个已验证 E8 调用**（`0x55CFA0`、`0x55D320`、`0x684B0A`、`0x79524B`）。站点所在内联路径入口 `0x664634` 的 E8 xref 为 0。
  - `0x787E21` / `0x787F23` 前向终止器 `0x78814F ret`；最近 prologue 候选 `0x7878FA`、`0x7877F7` 的 E8 xref 均为 0；`0x787770` 有 1 个（调用点 `0x77B44B`），但其距站点 500+ 字节且无法证明线性可达 → **该两站点的函数入口/xref 标记 STILL-MISSING**，理由：非标准 cdecl push-args-only 函数体，扫描窗口内无 push ebp/mov ebp,esp 或 sub esp prologue。

## 4. 假设判定

**H2（多处真实调用）**：3 个直接 `KERNEL32!WaitForMultipleObjects` IAT 调用站点（`0x664639`、`0x787E21`、`0x787F23`）均为真实 `ff15` 间接 call 编码，且每处都有显式 `WAIT_TIMEOUT(0x102)` 消费分支，非数据/诱饵。

## 5. 产物与边界

- 仅写入 `_r478/cardA_forensic.py`、`_r478/cardA_evidence.txt`、`_r478/cardA_summary.md`；未修改 `R14_COMMON/LEAD_LOCK/LEDGER/STATUS_BOARD/BOARD_ARCHIVE`。
- 全程静态取证：未启动 `gamemd.exe`，未做动态注入；全段只用 `disasm_lite` 分块扫描，`detail=True` 仅限命中站点局部窗口。
