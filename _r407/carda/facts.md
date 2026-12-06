# R407 Card A · 0x7208c1 [edi+0x18] 数组基址回溯与 0x720833 ebx 元素来源字节实证

**角色**：executor / hy4 / `work/cn:hy4flash-free`
**目标文件**：`ra2bench/gamemd.exe`
**sha256**：`73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
**ImageBase**：`0x400000`；`.text` RVA `0x1000`，VA `0x401000`，raw `0x1000`，rawsize `0x3e0000`
**取证方式**：只读静态 PE + 字节 + Capstone 5.0.7 流式反汇编；未启动 gamemd.exe；未整段 detail 常驻。
**裁决：H1（对象自有数组） + H4（数组下标）**

---

## 1. 正控 / 反控（全部实测 PASS）

| 地址 | 实际 hex | 实测反汇编 | 结论 |
|---|---|---|---|
| `0x720833` | `8d349d00000000` | `lea esi, [ebx*4]` | PASS |
| `0x7208c1` | `8b6f18` | `mov ebp, dword ptr [edi + 0x18]` | PASS |
| `0x7208cc` | `03ee` | `add ebp, esi` | PASS |
| `0x7208e1` | `8b5500` | `mov edx, dword ptr [ebp]` | PASS |
| `0x7208ec` | `d99a84020000` | `fstp dword ptr [edx + 0x284]` | PASS |
| 反控 `0x720834` | `349d` | `xor al, 0x9d` | PASS（不是 lea esi,[ebx*4]） |

**函数入口实测：`0x7207f0`**（上一函数 `0x7207e0 c3 ret` 后 15 个 `0x90` nop，首个非 nop 字节起；入口 `a074eca800 mov al, byte ptr [0xa8ec74]`；`sub esp,0x294`；`push ebx`；`push edi`；…；`0x720938 c3 ret`）。完整入口→出口 detail 列表见 `evidence.json → disasm.ins`（90 条）。

---

## 2. H1 证据链：`edi` 来自函数入口 `ecx`（thiscall `this`），`[edi+0x18]` 是对象自有数组

最关键 5 条地址 + hex：

1. `0x7207ff` `8bf9` — `mov edi, ecx`。入口后前 15 字节内，把调用约定的 `ecx` 直接装入 `edi`，无中间分配/构造调用。这是典型 MSVC thiscall 的 `this` 指针。
2. `0x720821` `8b4724` — `mov eax, dword ptr [edi + 0x24]`。紧随其后读取同一对象的 `+0x24` 字段，作为元素个数参与 `test eax,eax / jle`。
3. `0x720824` `33db` — `xor ebx, ebx`。`edi` 与 `ebx` 在循环前均由入口/立即数初始化，均非来自 `0x7c8e17` 分配链。
4. `0x720830` `8b4718` — `mov eax, dword ptr [edi + 0x18]`。入口后第 64 字节内即读取 `[edi+0x18]` 作为数组基址，与 `edi=ecx` 同属一个对象。
5. `0x7208c1` `8b6f18` — `mov ebp, dword ptr [edi + 0x18]` + `0x7208cc 03ee add ebp,esi` + `0x7208e1 8b5500 mov edx,[ebp]` + `0x7208ec d99a84020000 fstp [edx+0x284]`，完整构成「对象数组基址 → 4 字节索引 → 元素指针 → 实例字段写入」。

**窗口字节计数**（`0x720700..0x720900`，512 字节实测）：
- `8b4718` ×1（`0x720830`）、`8b6f18` ×2（`0x72086e`,`0x7208c1`）、`8b5718` ×1（`0x720887`）→ `[edi+0x18]` 读 4 次
- `8b4724` ×1（`0x720821`）；`8b5f24` ×0、`8b5f18` ×0、`8b4f18` ×0、`8b4700` ×0
- `mem18_disp_masked` = 2（掩码匹配口径不同，具体指令以 detail 列表为准）

**已排除**：
- H2（动态容器）：入口到 `0x7208ec` 全部 12 个 `call` 目标为 `0x407000`、`0x7c9ff0`、`0x4739f0`、`0x473c50`、`0x4085a0`、`0x473d10`、`0x408610`、`0x408560`、`0x7c9380`、`0x43ae50`、`0x431b80`；没有一个落在 `0x7c8e00..0x7c8f00`，`edi` 在入口之后未被任何 call 改写。
- H3（证据不足）：不成立，`edi` 唯一值写入点就是入口的 `mov edi,ecx`。

**仍缺证据**：`ecx` 的上游调用者及 `+0x18/+0x24` 字段的符号名 / 结构名。`out/reverse/symbols.json` 对本次 5 个目标地址直接命中 0 条，扫描命中 0 条，因此本文不写任何未实测的符号或字段名。

---

## 3. H4 证据链：`ebx` 是自增数组下标，由 `[edi+0x24]` 计数约束

最关键 5 条地址 + hex：

1. `0x720824` `33db` — `xor ebx, ebx`，循环前清零。
2. `0x720833` `8d349d00000000` — `lea esi, [ebx*4]`，4 字节缩放。
3. `0x720922` `8b4724` — `mov eax, dword ptr [edi + 0x24]`，每轮重新取元素个数。
4. `0x720925` `43` — `inc ebx`，自增；`0x720926 3bd8 cmp ebx, eax`；`0x720928 0f8c02ffffff jl 0x720830`，边界判定 + 回边。
5. `0x720830` `8b4718` — 回边目标重新装载 `[edi+0x18]` 数组基址，与 `ebx*4` 组合。

`0x720800..0x720938` 内 `ebx` 写入点（push/pop 不算值写入）仅：`xor ebx,ebx` (`0x720824`)、`inc ebx` (`0x720925`)；`cmp` 读 `ebx` 仅 `0x720926`；约束跳转 `jl 0x720830` 于 `0x720928`。**严格 H4 条件（xor+inc+cmp(ebx)+jcc 同时成立）= True**。

**已排除**：
- H5（外部索引）：`0x7207c0..0x720833` 内无 `mov ebx,[...]` 或 `pop ebx` 型外部值写入，唯一 ebx 值写入是 `xor ebx,ebx`。
- H6（证据不足）：不成立，循环三要素齐备。

**仍缺证据**：循环体内 `0x720855 call 0x7c9ff0`、`0x7208dc call 0x7c9380` 等调用的具体语义（需符号或动态任务，本卡静态范围内不推断）。

---

## 4. 交叉引用统计（.text 全段 64KB 分块 lite，仅统计不整段 detail）

| 模式 | 出现次数 |
|---|---|
| `8d34` 前缀（lea esi,[reg+ebx*4] 家族粗筛） | 593 |
| `8d34 modrm` 掩码筛 | 56 |
| `8d348d` 精确 | 20 |
| `8b5f18` 精确（`mov ebx,[edi+0x18]`） | 0 |

说明：目标 `lea esi,[ebx*4]` 实际编码为 `8d349d00000000`，其前缀 `8d349d` 不在上述 `8d348d` 精确桶内；`8b5f18` 全段 0 次，本函数内 `[edi+0x18]` 实际编码是 `8b4718` / `8b6f18` / `8b5718`，与卡面提示的「实际编码可能不同以实测为准」一致。

---

## 5. 产物与复算

- `evidence.json`：PE 段表、全部控制结果、90 条入口→出口 detail 指令、写点/读点、字节计数、分块 xref、符号命中、裁决布尔值。
- `forensic_a.py`：一次取证脚本（只读），可直接 `python3 forensic_a.py` 复算。
- `forensic_a.stdout.log`：脚本完整 stdout 快照。
- `commands.log`：本卡执行过的命令清单。

复算命令：`cd /home/t628/projects/ra2-campaign-forge/_r407/carda && python3 forensic_a.py`
