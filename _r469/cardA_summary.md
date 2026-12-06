# S469-R469-A 可复算摘要（HeapCreate IAT 槽 0x7E1298）

## 结论

**判定：H1** —— 唯一调用点 `0x7CF6C2`，句柄写入单一全局绝对槽 `0xB78B9C`，函数内无下游分配调用。

## 可复算依据

- EXE：`ra2bench/gamemd.exe`，长度 `4825360` 字节，SHA-256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`。
- PE32：ImageBase=`0x400000`；`.text` VA=`0x1000` raw=`0x1000` VirtualSize=`0x3DF38D` RawSize=`0x3E0000`；换算 `off = VA - 0x400000`。
- 导入严格证明（import 描述符 + INT，pefile 独立交叉核对一致）：
  - DLL=`KERNEL32.dll`，INT(OriginalFirstThunk) RVA=`0x793150`，FirstThunk(IAT) RVA=`0x3E10D0` → IAT 基 VA=`0x7E10D0`。
  - 条目 idx=`114`（`0x72`），INT 值=`0x79459C`，hint/name 文件偏移=`0x49859C`，hint=`411`，导出名=`HeapCreate`。
  - `0x7E10D0 + 114×4 = 0x7E1298`，算术自洽 → **0x7E1298 == KERNEL32.dll!HeapCreate**。
  - 红线：0x7E1298 是 IAT **数据槽**，不是函数指针，不赋予调用语义。
- 裸锚 `ff1598127e00` 全镜像命中数 = **1**，VA=`0x7CF6C2`（file off=`0x3CF6C2`），operand=`0x7E1298` 与 IAT 自洽。前后 16 字节：`c06a003944240868001000000f94c050` / `85c0a39c8bb7007415e8a900000085c0`。
- 三参数（stdcall 逆序，立即数/寄存器来源）：
  - `dwMaximumSize` = `push 0`（imm `0x0`，@`0x7CF6B3`）
  - `dwInitialSize` = `push 0x1000`（imm `0x1000`，@`0x7CF6B9`）
  - `flOptions` = `push eax`（@`0x7CF6C1`），来源链 `xor eax,eax`(@`0x7CF6B1`) → `cmp dword ptr [esp+8],eax`(@`0x7CF6B5`) → `sete al`(@`0x7CF6BE`) ⇒ 取值集合 `{0, 1}`（HEAP_NO_SERIALIZE 取决于调用方参数 `[esp+8]`），**非任意不可判定**。
- call 后 EAX 首次写回：`0x7CF6CA mov dword ptr [0xB78B9C], eax` → 全局绝对槽（`GLOBAL_ABSOLUTE_SLOT`），函数内 EAX→内存写回总数 = **1**（`cmp` 只读 eax 不计）。
- 函数边界：最近入口 `0x7CF64C`（prologue `55 8b ec 51 51 dd 45 08`，距调用点 `0x76`），最近 `ret` @`0x7CF6E8`（`c3`），长度 `0x9D` 字节。
- 函数内调用：E8 直接调用 4 处（`0x7CF659`、`0x7CF66C`、`0x7CF695`、`0x7CF6D1`），FF 间接调用 2 处（`HeapCreate`@`0x7CF6C2`、`HeapDestroy`@`0x7CF6E0`）。**下游分配调用 = 0**（HeapDestroy 属释放，不计入）。
- 全镜像 E8 rel32 扫描：总 `82661` 条；指向函数入口 `0x7CF64C` 的 **1** 条（来自 `0x7CF5EF`），指向调用点自身 **0** 条。字节级扫描不排除数据伪影。
- 正反控（全部实测）：
  - 正控 `ff1578127e00` 命中 **5**（含 `0x7C94B3` ✓，另 `0x7CF78C`、`0x7CFE78`、`0x7D0FFA`、`0x7D33C9`）。
  - 反控 `ff1598127e01` / `ff1597127e00` / `ff1599127e00` / `ff159a127e00` / `deadbeef` 命中数均为 **0**。
- H1 判据核对：唯一调用 ✓；句柄写单一全局槽 ✓；无对象字段传播 ✓；函数内无下游分配调用 ✓ → H1。（H2 前提「句柄进入对象/寄存器相对字段」= False。）
- 静态不可判定项：`flOptions` 的具体取值（运行期 `[esp+8]`，集合 {0,1}）、`HeapCreate` 实际返回句柄值、该全局槽运行期下游消费者；E8 字节级扫描可能含数据伪影。

## 轮次与进程

- 轮次：本卡申请 80 轮。卡面自报 **1 轮**（一条 python3 一次取证命令 + 产物写入；期间因 capstone SKIPDATA 异常与检测逻辑误判做了 2 次最小修补重跑，仍属同一取证流程）。re-tool 权威轮次本子代理侧不可读取，留待主会话记录。
- OVERTIME：否（80 轮预算内）。
- 后台进程：未启动任何后台进程；收口时孤儿进程 = 无。
- 证据全文：`cardA_evidence.txt`（164 行）。
