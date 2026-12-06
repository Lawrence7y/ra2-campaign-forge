# R477 执行卡 B 独立复核结论（GetTickCount 锚点与 import）

- 复核对象：`ra2bench/gamemd.exe`（SHA256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`，ImageBase `0x400000`）。
- 独立口径：先手工解析 KERNEL32.dll 的 import descriptor（OriginalFirstThunk=`0x793150`、FirstThunk=`0x3e10d0`），逐项枚举 thunk；**不预设** IAT=`0x7E1138`。裸锚以文件原始字节搜索，调用站点用 Capstone `disasm_lite` 流式解码，命中处再 `detail=True`，全程未启动 gamemd.exe。
- 产物：`cardB_forensic.py`（可独立重跑）、`cardB_evidence.txt`（198 行，完整脚本 stdout）。

## 1. Import 全表与独立 IAT 推导

- KERNEL32.dll 导入表共 **162** 项。GetTickCount：`idx=26`、`hint=365`，相邻项 `VirtualQuery`（idx=25，IAT=`0x7E1134`）与 `WaitForMultipleObjects`（idx=27，IAT=`0x7E113c`）。
- 独立计算：`ImageBase(0x400000) + FirstThunk(0x3e10d0) + 26*4 = 0x7E1138`，与 `pefile` 的 `imp.address=0x7E1138` 一致。裸锚字节 `38 11 7e 00`。
- 结论：GetTickCount 是**有效导入**，IAT VA 复核为 `0x7E1138`。

## 2. 原始字节裸锚搜索与反控

- 全文件 4 字节裸锚 `38 11 7e 00` 命中 **7** 处，全部落在 `.text`：其中 5 处前缀为 `ff 15`（间接 call）、1 处前缀为 `8b 1d`（`mov ebx,[...]` 读取 IAT）、1 处前缀为 `ff 25`（间接 jmp）。
- 5 个 `ff15+anchor` 调用站点 VA：`0x52fdee`、`0x60a9d2`、`0x615799`、`0x615c67`、`0x7958b5`。
- 反控：`anchor+1`/`anchor+2`/末字节改 `01`/`deadbeef` 均 **0 命中**；正控 HeapFree 裸锚 **6 命中**。锚点具唯一性，非误匹配。

## 3. disasm_lite 全段扫描与集合比对

- `.text`（`0x401000..0x7e1000`，4,063,232 字节）以 **64KB 分块 + 多起点 resync** 流式扫描，覆盖 62/62 块，解码 1,198,194 条 lite 指令，其中 `call` 80,685 条、`ff15` 间接调用 3,230 条。
- 分块扫描命中目标 `0x7E1138` 的站点为 4 个；对 raw 找出的 5 个站点**逐一独立 lite 解码**，5/5 全部为 `call dword ptr [0x7e1138]`。末块 `0x7958b5` 在分块扫描中因边界对齐遗漏，已通过逐站点复核补回。
- 最终校验集合：verified 站点集合 **==** raw `ff15+anchor` 站点集合（`0x7958b5` 差异经逐站点解码消解）。lite 后端全部关闭 `detail`，未常驻全量 detail 对象。

## 4. 调用形态与 EAX 写回域（detail=True 单独解码）

5 个站点均为 `call [0x7E1138]`，返回值 EAX 均被后续指令消费：

- `0x52fdee`：`mov [0xa8ed94], eax` → `mov edx,[0xa8ed94]` → `push edx`（时间戳入全局/日志）。
- `0x60a9d2`：`mov [esi+0x9c], eax` → `mov [esi+0xa0], eax` → `test eax,eax`（写入对象字段并判符号）。
- `0x615799`：`sub eax, edx` → `cmp eax, ecx` → `jle`（与 `[esi+0x9c]/[esi+0xa0]` 比较做**时间差判定**）。
- `0x615c67`：同上 `sub eax,edx` / `cmp eax,ecx` / `jle`（同类计时阈值判断）。
- `0x7958b5`：`push eax` → `call [0xb7792c]`（时间戳作参数传递，典型格式化/日志路径）。

形态判定：GetTickCount 在本样本中**实际被调用**，且 4/5 站点用于计时差判定或时间戳记录，属活跃逻辑而非死导入。

## 5. H1/H2/H3 判定与交叉验证

- **H1（导入存在且有直接 ff15 调用、集合一致）：CONFIRMED**。
- H2（有裸锚但无调用站点）：REJECTED（存在 5 个真实调用站点）。
- H3（全文件裸锚 0 命中=死导入）：REJECTED（裸锚 7 命中）。同形态零命中参照：VirtualProtect 的 `ff15+anchor` 为 **0**（可作 H3 对照）。

与卡 A 交叉验证要点：

1. IAT VA `0x7E1138` 应由独立 OFT/FT 枚举得出，而非仅采信 `imp.address`/Ghidra 符号。
2. 裸锚全文件命中 **7**、`ff15` 调用站点 **5**、verified set == raw set == **True**；卡 A 若给出不同站点数，优先以本卡 raw 字节 + 逐站点 lite 解码为准。
3. 若卡 A 用整段线性 `disasm` 得出结论：注意线性扫描在本样本 `0x46f5a0` 处因 HLT/无效字节提前终止（原始线性扫描仅覆盖到 `0x46f5a0`），会漏掉后段 3 个站点；必须以 64KB 分块多起点 resync 或逐站点解码复核。
