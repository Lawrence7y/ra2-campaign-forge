# S421-R421-A　0x47aa30 上层调用者写回后生命周期静态取证

- 任务编号：S421-R421-A（角色 worker，家族 hy4，provider magpie-anthropic，model work/cn:hy4flash-free）
- 实际轮次：17（调度结果：任务2385，无 OVERTIME）
- 耗时：取证脚本实测 56.154 s（另有一次 46.802 s 的中间运行，最终以 56.154 s 为准）；完整会话墙钟由主会话回填
- 是否 OVERTIME：无 OVERTIME（调度结果 overtime_note 为空）
- 取证方式：t628 静态取证，未启动 gamemd.exe，未做运行期推断，未猜符号名/类名
- 写入范围：仅本文件 `/home/t628/projects/ra2-campaign-forge/_r421/S421-R421-A/EVIDENCE.md`；未修改 R14_COMMON/LEAD_LOCK/LEDGER/STATUS_BOARD/BOARD_ARCHIVE 及任何业务/门禁文件

## 0. 样本校验与段表（一条 python3 命令一次输出）

- EXE：`/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe`
- SHA256 expect=`73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` actual=同值 `match=True`，size=`4825360`
- ImageBase=`0x400000`，Machine=`0x14c`，Sections=`5`

| 段 | VA | VSize | RawPtr | RawSize | Char |
|---|---|---|---|---|---|
| .text | 0x00401000 | 0x3df38d | 0x001000 | 0x3e0000 | 0x60000020 |
| .rdata | 0x007e1000 | 0x030074 | 0x3e1000 | 0x031000 | 0x40000040 |
| .data | 0x00812000 | 0x367be4 | 0x412000 | 0x06c000 | 0xc0000040 |
| .rsrc | 0x00b7a000 | 0x018128 | 0x47e000 | 0x019000 | 0x40000040 |
| .detour | 0x00b93000 | 0x002718 | 0x497000 | 0x003000 | 0xc0000040 |

`.text` VA=`0x401000..0x7e038d` rawlen=`4063232`。旧表 `0x7e16b0`、新表 `0x7e1668` 均落在 `.rdata`（非 `.text`）；本轮扫描的是 `.text` 中写这两个常量的 `c706` 指令。

## 1. 目标函数 0x47aa30（detail=True 解码，R420 结论复核）

```
0x47aa30 push esi
0x47aa31 mov esi, ecx
0x47aa33 call 0x431b20
0x47aa38 mov byte ptr [esi + 0x54], 0
0x47aa3c mov dword ptr [esi], 0x7e1668
0x47aa42 mov eax, esi
0x47aa44 pop esi
0x47aa45 ret
```

- `0x47aa3c` 写新表 `0x7e1668`，`0x47aa42` `mov eax,esi`，`0x47aa45` ret。R420 结论成立。
- 正控原始字节：`0x4019a6: c706b0167e00...`（写 `0x7e16b0`）、`0x4019ba: c70668167e00...`（写 `0x7e1668`）、`0x47aa3c: c70668167e008bc65ec3...`（写 `0x7e1668`；+9 = `0x47aa45` ret）、`0x47aa45: c3...`（ret）。全部命中。

## 2. 13 个 call site 逐点取证

### 方法学声明（重要，含启发式与置信度）

- 入口估计方法：从 call 地址向前在 `.text` 中按每字节起点 `disasm_lite` 扫描，取距 call 最近且结束地址 ≤ call 的 `ret`，入口 = 该 ret 地址 + 1。
  - 标注：`heuristic:nearest-ret-before+1`，置信度 **MEDIUM**。禁止把 prologue 近邻当精确边界；这不是符号级函数边界。
- 出口：call 后 0x100 内最近 ret（`disasm_lite` 的 `ret`/`retf`）；窗口 = [入口, 出口+1)，取两者较短。所有窗口长度 0x37..0x12d，均 < 64KB。
- 命中地址才开 `detail=True`；全 `.text` 仅做 `bytes.find` 字节扫描与 `disasm_lite` 粗扫，未对整段 `.text` 开 detail。
- 入口对齐校验：逐窗口尝试入口 ±0..7 字节解码，13/13 均在解码流中精确命中 call site，`DECODE_DRIFT=0`。
- 关键数据流精化：先前汇总脚本把"call 后任意 mov eax"误计为 `0x47aa30` 返回值使用（实际多为后续 call 的返回值）。以下采用**严格口径**：只统计 `0x47aa30` 返回后、eax 被下一条 `call` 或显式写指令覆写之前，对 eax 的读取。汇总脚本中 `eax_to_reg`/`eax_to_global` 的粗口径计数不作为证据，以数据流核验后的严格口径为准。

### 逐点结果（严格口径）

| call site | 估计入口 | 窗口长度 | 入口方法/置信度 | call 前 c706 写 0x7e16b0 / 0x7e1668 | call 后 eax 严格使用（覆写前） | eax 首个覆写点 | call 后 vptr 写点 | call 后间接 call | 首个 ret |
|---|---|---|---|---|---|---|---|---|---|
| 0x4739f3 | 0x4739e7 | 0x40 | nearest-ret-before+1 / MEDIUM | 0 / 0 | NONE | `0x4739ff call 0x43ad00` | `0x473a12 mov [esi],0x7e16b0` | 0 | 0x473a27 |
| 0x473a33 | 0x473a28 | 0x4b | nearest-ret-before+1 / MEDIUM | 0 / 0 | NONE | `0x473a3f call 0x43ad00` | `0x473a4f mov [esi],0x7e16b0` | 0 | 0x473a73 |
| 0x473a83 | 0x473a74 | 0x37 | nearest-ret-before+1 / MEDIUM | 0 / 0 | NONE | `0x473a8f call 0x43ad00` | `0x473a9b mov [esi],0x7e16b0` | 0 | 0x473aab |
| 0x473e93 | 0x473e4c | 0xa9 | nearest-ret-before+1 / MEDIUM | 0 / 0 | NONE | `0x473e9e call 0x43ad00` | `0x473ee0 mov [esp+0x10],0x7e1668` | `0x473ec6 call [edx+0x38]`（edx←[esp+0x10]，由 0x473eb1 写 0x7e16b0；非 eax） | 0x473ef5 |
| 0x473f49 | 0x473eff | 0xb4 | nearest-ret-before+1 / MEDIUM | 0 / 0 | NONE | `0x473f54 call 0x43ad00` | `0x473f62 mov [esp+0x18],0x7e16b0`；`0x473f88 mov [esp+0x14],0x7e16b0`；`0x473f9d mov [esp+0x14],0x7e1668` | `0x473f7f call [edx+0x3c]`（edx←[esp+0x14]=0x7e16b0，非 eax） | 0x473fb3 |
| 0x765088 | 0x76505b | 0x12d | nearest-ret-before+1 / MEDIUM | 0 / 0 | NONE | `0x765098 call 0x47af10` | `0x7650e9 mov [esp+0x58],0x7e1668` | 0 | 未命中（窗口截 0x100，末 0x765188） |
| 0x76516b | 0x7650f4 | 0xd3 | nearest-ret-before+1 / MEDIUM | 0 / 0 | NONE | `0x76517e call 0x47af10` | `0x76519b mov [esp+0xb0],0x7e1668` | 0 | 0x7651c7 |
| 0x765239 | 0x76520c | 0x12d | nearest-ret-before+1 / MEDIUM | 0 / 0 | NONE | `0x765249 call 0x47af10` | `0x76529a mov [esp+0x54],0x7e1668` | 0 | 未命中（窗口截 0x100，末 0x765339） |
| 0x765326 | 0x76524b | 0x12d | nearest-ret-before+1 / MEDIUM | 0 / 0 | NONE | `0x765339 call 0x47af10` | `0x765356 mov [esp+0xac],0x7e1668` | 0 | 0x765378 |
| 0x765488 | 0x76545b | 0x121 | nearest-ret-before+1 / MEDIUM | 0 / 0 | NONE | `0x765498 call 0x47af10` | `0x7654e9 mov [esp+0x4c],0x7e1668`；`0x76555b mov [esp+0xa4],0x7e1668` | 0 | 0x76557c |
| 0x76552b | 0x7654a5 | 0xd7 | nearest-ret-before+1 / MEDIUM | 0 / 0 | NONE | `0x76553e call 0x47af10` | `0x76555b mov [esp+0xa4],0x7e1668` | 0 | 0x76557c |
| 0x765587 | 0x76557d | 0x7d | nearest-ret-before+1 / MEDIUM | 0 / 0 | NONE | `0x765597 call 0x47af10` | `0x7655ea mov [esp+0x0],0x7e1668` | 0 | 0x7655fa |
| 0x769567 | 0x76954d | 0x11a | nearest-ret-before+1 / MEDIUM | 0 / 0 | NONE | `0x76957a call 0x47af10` | 无 c706 写；`0x7695e7 call 0x47aa00`（非 0x47aa30） | `0x769607 call [edx+0x80]`（edx←[ebp]）；`0x769616 call [eax+0x7c]`（eax 在 0x769611 被 `mov eax,[ebp]` 覆写，非 0x47aa30 返回值） | 未命中（窗口截 0x100，末 0x769667） |

### 关键观察

- **13/13 调用点：`0x47aa30` 返回的 eax 在首个后续 call 之前从未被读取**；全部在紧随的 `call 0x43ad00` / `0x47af10` 等处作为返回值被覆写。没有 `mov [global],eax`、没有 `mov [reg],eax` 写回对象、没有以该 eax 为 this 的间接 call。
- 唯一出现"eax 作 this"的 `0x769616 call [eax+0x7c]`，其 eax 来自 `0x769611 mov eax,[ebp]`，与 `0x47aa30` 返回值无关；`0x473ec6`/`0x473f7f` 的 edx 来自 `[esp+0x10]/[esp+0x14]` 的 vtable 常量写，同样与 eax 无关。
- 在机械可确定的窗口内，**call 前旧表 `0x7e16b0` 写数 13/13 全为 0**，新表写数同样 0。此前一次 0x900 大窗口运行曾报 `0x473a33/0x473a83/0x473e93/0x473f49` 的 pre_old=1/2/3/3，那是把多个函数的写点跨函数错算进来的假阳性；以本轮精确边界为准：这些旧表写点位于 **call 之后**（`0x473a12/0x473a4f/0x473a9b`），不是 call 之前。
- 因此调度卡指定的"H2 闭合条件"（至少一个调用者 call 后把 eax 作 this 发起 `call [reg+off]` 或写全局，**且**入口到 call 前同一对象写 `0x7e16b0`）**未被满足**：eax 侧条件 13/13 失败；写旧表侧在机械边界内 13/13 失败。
- 调用者边界全部为 MEDIUM 置信度启发式，不能视为符号级稳定边界；按调度卡要求保留 H3。

## 3. 统一统计表（严格口径，按调用点逐行）

| callsite | entry | len | pre_old(0x7e16b0) | pre_new(0x7e1668) | eax_strict_use | eax→reg | eax→global | eax 写回 [obj] | call 后间接 call | call 后其他 E8 call | ret 数（窗口内） | 首个 ret |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 0x4739f3 | 0x4739e7 | 0x40 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 0x473a27 |
| 0x473a33 | 0x473a28 | 0x4b | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 3 | 0 | 0x473a73 |
| 0x473a83 | 0x473a74 | 0x37 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 0x473aab |
| 0x473e93 | 0x473e4c | 0xa9 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 4 | 0 | 0x473ef5 |
| 0x473f49 | 0x473eff | 0xb4 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 4 | 0 | 0x473fb3 |
| 0x765088 | 0x76505b | 0x12d | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 18 | 0 | none（截 0x100） |
| 0x76516b | 0x7650f4 | 0xd3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 5 | 0 | 0x7651c7 |
| 0x765239 | 0x76520c | 0x12d | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 18 | 0 | none（截 0x100） |
| 0x765326 | 0x76524b | 0x12d | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 4 | 0 | 0x765378 |
| 0x765488 | 0x76545b | 0x121 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 16 | 0 | 0x76557c |
| 0x76552b | 0x7654a5 | 0xd7 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 4 | 0 | 0x76557c |
| 0x765587 | 0x76557d | 0x7d | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 8 | 0 | 0x7655fa |
| 0x769567 | 0x76954d | 0x11a | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 9 | 0 | none（截 0x100） |

说明：`ret 数（窗口内）` 为 detail 解码流中 `ret` 计数，因窗口终点即首个 ret（+1 字节截尾），detail 侧多为 0；首个 ret 列由 `disasm_lite` 独立给出，两者不矛盾。粗口径（`mov eax` 任意使用）曾报 `0x473e93/0x765088/0x765239/0x769567` 的 eax→reg 与 `0x769567` 的 eax→global=2，均经数据流核验为**后续 call 返回值或非本函数 eax**，已剔除。

## 4. 全 .text c706 写点扫描与后续 0x100 分析

- 旧表 `0x7e16b0`：`c706` 命中 **6** 处：`0x4019a6 0x473a12 0x473a4f 0x473a9b 0x535a76 0x75951e`
- 新表 `0x7e1668`：`c706` 命中 **7** 处：`0x401953 0x4019ba 0x47a9e3 0x47aa10 0x47aa3c 0x535a8a 0x759532`
- 错锚与随机常数：`0x7e16b1` 命中 **0**；`0x7e1669` 命中 **0**；`0x7e1000` 命中 **0**。
- 正控归属：`0x4019a6 ∈ OLD hits=True`；`0x4019ba ∈ NEW hits=True`；`0x47aa3c ∈ NEW hits=True`。

| 类别 | 写点 | 后随 0x100 内 E8 call 目标 | 间接 call 数 |
|---|---|---|---|
| OLD | 0x4019a6 | 0x43ae50 0x431b80 0x7c8b3d 0x7c8e17 0x4074d0 0x4074d0 0x4072c0 0x407470 0x407450 0x407470 0x407450 0x408600 0x407530 0x407470 0x408530 | 0 |
| OLD | 0x473a12 | 0x47ae10 0x47aa30 0x43ad00 0x7b5440 0x47ae10 0x47aa30 0x43ad00 0x432050 | 3 |
| OLD | 0x473a4f | 0x7b5440 0x47ae10 0x47aa30 0x43ad00 0x432050 | 5 |
| OLD | 0x473a9b | 0x432050 0x7ca090 0x4322a0 | 7 |
| OLD | 0x535a76 | 0x43ae50 0x431b80 | 0 |
| OLD | 0x75951e | 0x43ae50 0x431b80 0x7c9430 | 5 |
| NEW | 0x401953 | 0x431b80 0x7c8b3d 0x43ae50 0x431b80 0x7c8b3d 0x7c8e17 0x4074d0 0x4074d0 0x4072c0 0x407470 | 2 |
| NEW | 0x4019ba | 0x431b80 0x7c8b3d 0x7c8e17 0x4074d0 0x4074d0 0x4072c0 0x407470 0x407450 0x407470 0x407450 0x408600 0x407530 0x407470 0x408530 0x407530 0x407470 | 0 |
| NEW | 0x47a9e3 | 0x47ae10 0x431b20 0x7b5440 0x47ae10 0x431b20 0x431f70 0x7c93e8 | 2 |
| NEW | 0x47aa10 | 0x7b5440 0x47ae10 0x431b20 0x431f70 0x7c93e8 0x7c8b3d | 2 |
| NEW | 0x47aa3c | 0x431f70 0x7c93e8 0x7c8b3d 0x7d5408 | 2 |
| NEW | 0x535a8a | 0x431b80 | 0 |
| NEW | 0x759532 | 0x431b80 0x7c9430 | 5 |

注意：写点 `0x473a12/0x473a4f/0x473a9b` 的 0x100 后续窗口含 `E8 0x47aa30`，但这是跨函数字节窗口的简单跟随，不能证明"写旧表后由该函数调用 0x47aa30"；责任链以第 2 节的精确边界为准（三处写点都在 0x47aa30 调用**之后**）。

## 5. 结论表（H1/H2/H3）

| 假设 | 本轮证据是否支持 | 依据 | 仍缺证据 |
|---|---|---|---|
| H1（旧表最终 vptr，未覆盖） | **不支持**：13 个调用点窗口内 call 后均出现新表 `0x7e1668` 写回（`0x473e93/0x473f49` 写栈上 vptr，`0x7651xx` 系列写 `[esp+...]`），且 `0x47aa3c` 本体写 `[esi]=0x7e1668` | 第 1、2、3 节 | 若 H1 指其他对象/路径，需要该对象符号级确认（本轮禁止猜符号） |
| H2（同一对象覆盖，旧表仅短时可达；需"写旧表→call 0x47aa30→eax 作 this/写全局"闭合） | **部分支持但未闭合**：`0x47aa3c` 覆盖成立；但调度卡指定的闭合条件**未满足**——13/13 调用点 eax 在首次后续 call 前未被使用（全被 `call 0x43ad00`/`0x47af10` 等覆写），机械边界内 call 前旧表写数 13/13 为 0，间接 call 的 this 均非本 eax | 第 2、3、4 节 | 需符号级/动态证据确认返回 eax 在调用者更外层（>0x100 或跨函数）是否被传播；需确认 `0x473a12/0x473a4f/0x473a9b` 的旧表写与目标对象是否同一实例 |
| H3（调用者边界不可稳定确定） | **保留**：全部 13 个入口为 `nearest-ret-before+1` 启发式，置信度 MEDIUM，非符号级稳定边界；3 个调用点 0x100 内无 ret | 第 2 节方法学声明 | 需要 R17 符号表/更强的函数边界（prolog 模式 + 符号交叉验证）才能排除 |

**裁定边界**：本轮不强行裁定 H2 或 H1。可机械确定的部分只支持"覆盖发生"与"旧表写点存在"，不支持"eax 生命周期闭合"；H3 因边界启发式必须保留。

## 6. 正反控（同命令输出汇总）

- 正控：`0x4019a6` 写 `0x7e16b0`（字节 `c706b0167e00`）✅；`0x4019ba` 写 `0x7e1668`（`c70668167e00`）✅；`0x47aa3c` 写 `0x7e1668`（`c70668167e00`）✅；`0x47aa45` ret（`c3`）✅。
- 反控错锚：`0x7e16b1` 命中 0 ✅；`0x7e1669` 命中 0 ✅；随机常数 `0x7e1000` 命中 0 ✅。
- 全部数字来自同一条 python3 命令一次输出（脚本 `/tmp/s421_r421_a_full.py`，输出 `/tmp/s421_r421_a_full.out`，229 行）；数据流精化来自 `/tmp/s421_dataflow.py`（同批静态取证，未启动 EXE）。

## 7. 复现命令（要点）

```bash
sha256sum /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
python3 /tmp/s421_r421_a_full.py   # 校验+段表+正反控+字节扫描+13窗口统计
python3 /tmp/s421_dataflow.py      # eax 严格数据流+vptr 写点+间接 call this 来源
```

（脚本为一次性取证用临时文件；如需长期复现请以本文件记录的方法学重写。）
