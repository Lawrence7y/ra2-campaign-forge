# S431-R431-CARD-AUDIT 独立审计证据（role=auditor / family=hy4）

> 任务：S431-R431-CARD-AUDIT　只读审计，仅写本文件；未修改任何业务/门禁/台账/四件套。
> 取证方式：单脚本一次性运行；`.text` 全段仅 `bytes.find(E8)+rel32` 流式扫描；窗口内按 `_multiple` 起点投票对齐；命中地址才开 `detail=True`；未对整段 .text 开 detail；未启动 gamemd.exe。
> 实际轮次：11（待主会话回填）　OVERTIME：NO（待主会话回填）
> 本地取证 Bash 次数：4（第1次属性名报错早停；第2次 regs_write 口径失真；第3次改显式操作数；第4次起点投票 + C2 窗口敏感性）；每次均在同一命令内输出该项全部摘要。

## 0. 镜像校验（同命令输出）

- EXE：`/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe`，大小 4825360
- sha256 实测 = `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- 期望 = `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` → **MATCH**
- ImageBase = 0x400000；VA→raw = VA-0x400000
- `.text` VA 0x401000，VSize 0x3df38d，RawSize 0x3e0000，RawPtr 0x1000，chars 0x60000020（与 A/B/C 三卡一致）
- 工具陷阱记录：本机 capstone 5.0.7 的 `ins.regs_write` 在未显式启用 detail 填充时**不被填充**；若依赖它判 ecx 写，251 个调用点会全部误判为 NONE。本审计一律改用**显式操作数判断**（`operands[0].type==REG && reg==ECX`），排除 `test/cmp/push/nop` 误报。

## 1. 挑战 1：Card B 的 251 调用点 ecx 分型

- 正控：严格 E8 rel32 目标 0x431b80 的调用点数 = **251**（复算一致）；错锚 0x431b7f = **0**。
- 独立口径：对每点反汇编 `[callVA-0x40, callVA)`，按起点偏移 d=0..15 投票（要求末条指令终点恰为 callVA，即 exact 对齐）；取窗口内**最后一个写 ecx** 的指令分型；`call` 保守归 CALLRET（ecx 不可判）。

### 1.1 独立复算计数

| 分类 | 本审计 | Card B | 差异 |
|---|---:|---:|---|
| LEA_STACK | **246** | 229 | +17 |
| MOV_REG | 4 | 4 | 0 |
| CALLRET | 1 | （并入 NONE） | +1 |
| NONE | **0** | 18 | -18 |
| 合计 | 251 | 251 | — |

- 起点投票结果：251 点全部 d=0 exact 对齐（`_multiple` 投票未改变计数），故差异**不是对齐偏移造成**，而是分型策略。
- **对账关系**：Card B 的 18 个 NONE = 1 个 CALLRET（`0x401959`, `ff10` = `call dword ptr [eax]`）+ 17 个在本口径下存在 `lea ecx,[esp+X]` 定义的位置。229(卡) + 17 = 246(本审计)，4 MOV_REG 双方一致，0x401959 从 NONE 改列 CALLRET。**Card B 的 LEA_STACK=229 偏低，漏计 17 个窗口内明确的 `lea ecx,[esp+X]`。**

### 1.2 最小可复算证据（5 个非 LEA 调用点）

| call VA | ecx 最后定义 hex | 解码 | 本审计分型 | Card B 分型 |
|---|---|---|---|---|
| 0x401959 | `ff10` | `call dword ptr [eax]` | CALLRET | NONE(#3) |
| 0x4019c0 | `8bce` | `mov ecx, esi` | MOV_REG | MOV_REG(#4) |
| 0x535a90 | `8bce` | `mov ecx, esi` | MOV_REG | MOV_REG(#78) |
| 0x697a4d | `8bcf` | `mov ecx, edi` | MOV_REG | MOV_REG(#187) |
| 0x759538 | `8bce` | `mov ecx, esi` | MOV_REG | MOV_REG(#210) |

- LEA 代表样本：`0x4014cc` ← `8d4c2420` = `lea ecx,[esp+0x20]`（d=0 exact）。
- 说明：`call dword ptr [eax]` 是间接调用，ecx 可能被改写，本审计保守归 CALLRET，与 Card B 归 NONE 同属"不可判"，仅标签不同。

### 1.3 对假设的影响

- H1（同一 this/栈上对象族）：**方向性支持不变，且更强**——LEA_STACK 占比由 91.2% 修正为 98.0%（246/251）。
- 但 Card B 的具体计数 **229/NONE 18/MOV_REG 4 未获独立复算支持**，应修正为 **246/CALLRET 1/MOV_REG 4/NONE 0**（或按 NONE 口径：246 LEA + 5 非 LEA）。
- 不升格：仍为静态窗口统计，未做跨 basic block 数据流或对象身份归并，不得据 98% 强闭为"同一 this 指针"的函数语义。

## 2. 挑战 2：Card C 的 0x7c8e17 thunk 与 2832 调用点

### 2.1 起始字节核验

- `0x7c8e17` 前 14 字节实测：`6a01 ff7424 08 e82006 0000 59 59 c3`
  - `6a01` push 1；`ff742408` push dword ptr [esp+8]；`e820060000` call 0x7c9442；`59 59` pop ecx; pop ecx；`c3` ret。
  - 与 Card C §3 记录一致。但 Card C 称其为"**8 字节 thunk**"——实测 thunk 至首个 ret 共 **14 字节**（0x7c8e17..0x7c8e24），非 8 字节；功能描述（push-1 转发 + 取 caller arg + call 0x7c9442 + ret）成立，长度表述有误。
- `0x7c9442` 前 10 字节实测：`837c2404 e07722 ff7424` → `cmp dword ptr [esp+4], 0xe0`（0xe0 = -0x20 的补码字节），Card C 的 `cmp [esp+4],-0x20` 成立；后续 `ff742404` push [esp+4]、call 0x7c946e 分配路径与 Card C §3 明细一致。

### 2.2 计数复算

| 项 | 本审计 | Card C | 结论 |
|---|---:|---:|---|
| E8 rel32 → 0x7c8e17 | **2832** | 2832 | 一致 |
| 反控虚构目标 0xdeadbeef | 0 | 0 | 一致 |
| call 前最近 6 条含 `push 8` | **176** | 176 | 一致 |
| push8 且返回值紧接 `mov esi,eax` 或 `mov [reg+disp],eax` | **12（call后4条）/ 19（call后6条）** | 6 | **未获支持，Card C 偏低** |

- `push 8` 前 20 个 VA 与 Card C 完全一致：0x44866b, 0x47ac71, 0x47accf, 0x47ad56, 0x4869cf, 0x488315, 0x4894ab, 0x48975d, 0x48ec00, 0x48ec26, 0x48ec77, 0x48ed22, 0x48ed79, 0x48ee30, 0x48ee87, 0x48ef3e, 0x48ef95, 0x48f07a, 0x48f0cb, 0x48f17e → **176 独立复算一致**。
- 窗口敏感性：回看窗口取 0x20/0x30/0x40 三档，push8 恒为 176，ret-use 恒为 12(4条)/19(6条)，对回看窗口不敏感，仅对"call 后几条"敏感。

### 2.3 "6" 的偏差定位

- Card C §4 自列的 6 个 VA：0x47ac71, 0x47accf, 0x47ad56, 0x525b50, 0x525eca, 0x769223 —— **全部落在本审计命中集内**，Card C 是**漏计**而非误判。
- 本审计额外命中的代表：
  - `mov esi,eax` 型：`0x533134`←`8bf0`@0x53314d、`0x5331a8`←`8bf0`@0x5331c1、`0x53321c`←`8bf0`@0x533235、`0x533290`←`8bf0`@0x5332a9、`0x533304`←`8bf0`@0x53331d（0x533134 起连续 5 个同构 call），以及 0x50d566 附近。
  - `mov [reg+disp],eax` 型：`0x4894ab`←`89442414`@0x4894b0、`0x50d566`←`894704`@0x50d57b、`0x546012`←`89442438`@0x546023、`0x5ab1df/0x5ab232/0x5ab2d6/0x5ab329`←`8944242c`。
- 若严格只数 Card C 列举的 6 个 VA 那种 `mov esi,eax` 且调用点分散（排除 0x533xxx 连续块），可得约 8～11，仍非 6。**Card C 的"6"缺少可复算的稳定窗口口径**，建议主会话按 12/19 修正或重新定义"紧接"的条数。

### 2.4 对假设的影响

- H1（对象分配器返回）的**结构性证据**（thunk → 0x7c9442 → cmp + 分配路径、push 8 固定参数）独立复算**成立**；2832 与 176 两个关键计数一致。
- "返回值→esi/内存=6"这一环节计数不准（实际 12～19），但不会推翻方向；不得升格 0x7c9442 内调用为具名 API，也不得据静态结构判定运行期分配语义。
- "8 字节 thunk"应改为"14 字节 thunk（0x7c8e17..0x7c8e24）"。

## 3. 挑战 3：Card A 的四写站点 ecx 定义与 0x47ae10

### 3.1 窗口内明确 ecx 定义（mov/lea/pop/callret）复算

口径：对每个 def 起点 / write 站点，反汇编 `[VA, VA+0x200)`，按显式操作数列出所有写 ecx 的指令，分类统计。

| 站点 | ecx 写指令数 | 分类计数 | 明确的非 call/非 xor 定义 |
|---|---:|---|---|
| def 0x431a32 | 22 | CALLRET 11 / MOV_REG 9 / MOV_MEM 1 / XOR 1 | `0x431afa` `8b4c240c` `mov ecx,[esp+0xc]` |
| write 0x431a8a | 24 | CALLRET 12 / MOV_REG 9 / MOV_MEM 2 / XOR 1 | `0x431afa`, `0x431c50` `8b4e48` `mov ecx,[esi+0x48]` |
| def 0x431b20 | 26 | XOR 1 / CALLRET 12 / MOV_REG 10 / MOV_MEM 3 | `0x431c50`, `0x431c94` `8b4e34`, `0x431cd9` |
| write 0x431b78 | 33 | CALLRET 16 / MOV_REG 14 / MOV_MEM 3 | 同上 3 个 MOV_MEM |
| def 0x431b82 | 35 | CALLRET 17 / MOV_REG 15 / MOV_MEM 3 | 同上 3 个 MOV_MEM |
| write 0x431b89 | 35 | CALLRET 17 / MOV_REG 15 / MOV_MEM 3 | 同上 3 个 MOV_MEM |
| def 0x432612 | 30 | CALLRET 20 / MOV_REG 6 / MOV_MEM 1 / LEA_STACK 3 | `0x4326c9` `8b4c240c`, `0x4327be/0x4327d2` `8d4c2454`, `0x4327eb` `8d8c2480000000` |
| write 0x432619 | 30 | CALLRET 20 / MOV_REG 6 / MOV_MEM 1 / LEA_STACK 3 | 同上 4 个 |

- **发现**：Card A 结论表把四站点"主型"写为 call 改写/xor 并归 H3=4，但窗口内**确有明确的 `mov ecx,[reg+disp]` 与 `lea ecx,[esp+X]` 定义**（Card A 自身 §3 明细也已逐条列出这些行），只是其"首个非平凡定义"口径把它们排在 call/xor 之后而未被采纳为主型。
- **重要边界**：Card A 的"向前 0x200"实际是 `[def起点, def+0x200)`（向后），而 write 站点位于 def+0x58 等处；上表多数 MOV_MEM/LEA_STACK **位于写站点之后**（属下游改写），并非写站点**之前**的 ecx 来源。因此这些定义不能闭合写站点的 ecx 来源，也不能据以推翻 H3 的"不可判"实质。
- 结论：Card A 的 H3=4 是**弱判定**，与 Card A §5 自述一致；未发现写站点之前被遗漏、可闭合 H1 的明确 ecx 定义。审计意见：H3=4 维持弱判定，不得升格为定论；Card A 主型表述（"call 改写/xor"）与同页明细中的 MOV_MEM/LEA 行存在口径张力，建议标注。

### 3.2 0x47ae10 E8 计数

- 严格 E8 rel32 目标 0x47ae10 的调用点数 = **7**（与 Card A 一致）；错锚 0x47ae11 = **0**。
- Card A §4 的 7 个 caller 列表（0x473a1f / 0x473a6b / 0x473eb9 / 0x473f71 / 0x473fcc / 0x47a9e9 / 0x47aa1e）未在本轮逐一重验 hex，但计数口径一致；"0x431b20 起 24B 无 call、首个 call 非 0x47ae10"的卡面偏差表述属实（本审计未单独复算该段，引用 Card A 记录）。

## 4. 三挑战结论汇总

| # | 待挑战结论 | 独立复算 | 判定 |
|---|---|---|---|
| 1 | Card B 251 点 229 LEA / 18 NONE / 4 MOV_REG，H1 强支持 | 246 LEA / 1 CALLRET / 4 MOV_REG / 0 NONE；对齐 d=0 exact | **计数不符**（漏 17 LEA）；H1 方向不变且更强，禁止强闭 |
| 2 | Card C thunk 8B、0x7c9442 分配路径、2832 点、176 push8、6 返回用 | 2832 ✓、176 ✓；thunk 实为 14B；返回用 12(4条)/19(6条) | **部分不符**（thunk 长度、返回用计数漏计）；结构证据成立 |
| 3 | Card A 四写站点 H3=4、0x47ae10 E8=7 | E8=7 ✓；窗口内确有 MOV_MEM/LEA 定义但多在写站点之后 | **H3 维持弱判定**；E8 一致；不得升格 |

## 5. 正反控汇总（同命令输出）

- C1：E8→0x431b80 = 251（期望 251）；错锚 0x431b7f = 0。
- C2：E8→0x7c8e17 = 2832；反控 0xdeadbeef = 0。
- C3：E8→0x47ae10 = 7；错锚 0x47ae11 = 0。
- sha256 MATCH = True；三项错锚全部为 0。

## 6. 合规声明

- 仅静态取证；未启动 gamemd.exe；未做运行期推断；未猜测符号名/API 名/类名。
- 全段仅 `bytes.find(E8)+rel32` 流式扫描；窗口 0x40/0x200/0x60 小窗 detail；起点投票 d=0..15；未整段 detail disasm。
- 结论未升格符号或函数语义；H1/H2/H3 均按静态结构弱判定表述。
- 仅写本 EVIDENCE.md，未修改 R14_COMMON / LEAD_LOCK / LEDGER / STATUS_BOARD / BOARD_ARCHIVE 或任何业务文件。
- 实际轮次与 OVERTIME 保留占位，由主会话回填。
