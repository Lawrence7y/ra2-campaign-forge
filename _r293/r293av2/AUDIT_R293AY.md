# AUDIT_R293AY — 跨家族只读审计：复核 R293AW / R293AX 执行卡与规则 D 复算

审计角色：deepseek 只读审计（非主力家族）。**未运行 `gamemd.exe`，未做动态注入，未修改任何托管文件（R14_COMMON / LEAD_LOCK / LEDGER / STATUS_BOARD / BOARD_ARCHIVE 全程只读）**，未派发子代理。所有数字由本卡从 `ra2bench/gamemd.exe` 与 `_r281_lead/insn.tsv` 重新实测，不复用 AW/AX 的中间结论。

审计对象与可复算基线（本轮实测）：

| 文件 | sha256 | 行数 |
|---|---|---|
| `_r293/r293aw/evidence_r293aw.py` | `ce974d1bcc86601a195bd27a37cafeb8ab38338e6b7459aaf8e6113ee7b8ae74` | 183 |
| `_r293/r293aw/EVIDENCE_R293AW.raw.txt` | `6ebed85f2619e59635fce31435d904860f3a4333b2201df0d2e1f8a6d2972705` | 304 |
| `_r293/r293ax/forensic.py` | `5ba26b224ab062dffe95c25bdec47b3b55114a6b65393d03ed266c2019740671` | 297 |
| `_r293/r293ax/evidence_raw.txt` | `31adde3317c7ff6cb9e5600ac3561c79205bcf8446fe365622aeffbdb0b9bfcb` | 631 |
| `_r293/r293ax/evidence.json` | `643dd74375131206fd6da3d76571ba24e46a16959602b8173a59d6a24cd56914` | 444 |
| `_r293/r293aw/lead_recalc.py` | `1c404910a9a1ff03ab9bc64a659befdb4335de9f28f9f492ca3211a17c134eb8` | 103 |
| `_r293/r293aw/lead_recalc.txt` | `0a2c296f8eaa66c1a72e35575073d0722864d615cfe8594576b2be67d608b51b` | 68 |

exe sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`；TSV sha256 `3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e`、1,392,706 行。全部 sha256 与 AW/AX 卡面声明一致。

---

## 1. 五项审计结论表

| # | 审计项 | 结论 | 一句话依据 |
|---:|---|---|---|
| 1 | 执行卡结论 vs 原始字节 / TSV（12 条 E8、0/12 宿主引用、正控 11 / 负控 4、写点四字节、边界字节、槽读取链、`ret 4`） | **PASS**（内容全对）／**FAIL**（文档保真度） | 12 条地址与机器码逐条复现且 Capstone 全部解码为 `call 0x5bda80`；宿主窗口 0/12 在两种独立窗口定义与 ±0x1000 半径下均为 0；但 AX 卡面 `mov reg,[mem]` **76 条**与原始输出 **97 条**不符，且三处 raw 行号引用全部错位 |
| 2 | AX 将「写后 `mov edx,[ebp]` → `call [edx+0x60]`」归为槽读取候选是否过度解读；`edx==0x7e1964` 边界声明是否充分 | **PASS**（归类与边界声明充分）／**FAIL**（其中一条表长断言） | 机器码 `8b55008bcdff5260` 与三次 `[ebp+0]` 重装载实测成立，§5-L97/§9-L132 明确「不能证明运行期 `edx` 仍等于 `0x7e1964`」并拒绝据此推翻 UNDETERMINED；但「`0x60/4=24` 超出 `0x7e1964` 16 项表（0..0x3c）」为错，该表实为 **55** 项连续 `.text` 指针（0..0xd8），slot 0x60 = `0x565bc0` |
| 3 | 是否把静态字节说成运行期虚表读取 / 字段名坐实 | **PASS** | 两份证据卡无任何类名/字段名，AW 全文仅以「不能证明运行期」形式出现该词；AX 的 `vptr` 仅作结构性标注，并在 L97 显式断开运行期推断 |
| 4 | 正反控能否证明检测器有效；`lead_recalc.py` 是否真正独立 | **PARTIAL**（控制集 PASS／缺 1 个必要负控）／**PASS**（独立性） | pos/neg/neg2/mutation 四项在 raw L628 与源码双重核实为 PASS；但检测器把 `call` 的 `regs_write` 只记为 `esp`，实测对「`mov edx,[ebp]; call 0x401000; call [edx+0x60]`」仍报候选（陈旧装载假阳性），控制集未覆盖该形态。`lead_recalc.py` 仅 import 标准库+capstone+pefile，无子代理脚本 import/exec（`subprocess` 为空挂载） |
| 5 | `.text` size `0x3e0000` 与 `0x3df38d` 差异是否诚实标注 | **FAIL** | 实测 `VirtualSize=0x3df38d`、`SizeOfRawData=0x3e0000`、尾部 `0xc73` 字节全零填充且无非零字节；AW/AX 只写 VS，主会话 `lead_recalc.txt` L2 直接把 RS 打印成 `TEXT 0x401000 0x3e0000` 并以其为扫描上界，全链路无一处并列两个值或说明该填充区。对结论无影响（填充区 0 命中） |

总评（详见 §7）：**AW 结论可采信；AX 的两条核心事实（写点语境、槽读取结构）可采信，但其一条派生断言（表长 16 项）与三处行号/计数引用必须更正；Q1 的全部关键数字无一被推翻。** 依卡要求，本卡不做四件套写入，最终采信仍以主会话规则 D 复算为准。

---

## 2. 第 1 项：关键数字逐条复算

### 2.1 十二条 `E8 rel32` → `0x5bda80`

独立路径：不读 TSV，直接对 `.text`（`VA 0x401000`，长度取 `VirtualSize 0x3df38d`）做单遍 `disasm_lite(skipdata=True)`，对 `mnemonic=='call' and size==5 and byte0==0xe8` 计算 `target=(va+5+rel32)&0xffffffff`。

| # | 地址 | 5 字节 | Capstone detail 复核 |
|---:|---|---|---|
| 1 | `0x52c394` | `e8e7160900` | `call 0x5bda80` OK |
| 2 | `0x52daf4` | `e887ff0800` | OK |
| 3 | `0x560da9` | `e8d2cc0500` | OK |
| 4 | `0x5610bf` | `e8bcc90500` | OK |
| 5 | `0x63a727` | `e85433f8ff` | OK |
| 6 | `0x63aa59` | `e82230f8ff` | OK |
| 7 | `0x63ac4e` | `e82d2ef8ff` | OK |
| 8 | `0x653d6a` | `e8119df6ff` | OK |
| 9 | `0x6856ff` | `e87c83f3ff` | OK |
| 10 | `0x685e4f` | `e82c7cf3ff` | OK |
| 11 | `0x6864d8` | `e8a375f3ff` | OK |
| 12 | `0x6865ee` | `e88d74f3ff` | OK |

`count=12`、`ALL_DECODE_OK=True`、与 AW raw L8–L20 逐字节相同。**范围精确定义**：本轮证明的是「`E8 rel32` 入边 = 12」；`jmp`（`E9/EB`）与 `FF25/JMP [mem]` 形态不在本轮重算范围（R293AV AT2 已报 `jmp=0`）。全文件（含 `.rdata/.data/.rsrc/.detour`）`E8→0x5bda80` 字节形态命中仅上述 12 条，其余段为 0。

### 2.2 0/12 宿主窗口引用（并做了半径加固）

用了三套窗口定义，全部为 0：

| 窗口定义 | 正控 `0x7e1950..0x7e19b0` | 负控 `0x7e2000..0x7e2060` |
|---|---:|---:|
| AW 卡面窗口（入口跳过 `nop`，出口含 `ret`） | 0/12 | 0/12 |
| 主会话 `lead_recalc.win()` 窗口（`lo=prev_bound+1`、`hi=next_bound`） | 0/12 | 0/12 |
| `call±0x400` 与 `call±0x1000` 邻域 | 0 | 0 |

加固指标：12 个 call 点到全 `.text` 最近一条九表族/负控引用的距离，最小值 `0x5c98b`（`0x5610bf` 一带最近），即窗口放宽到 ±0x5000 仍为 0。因此「0/12」不是边界选取的假象。

AW 对边界不确定时的后备（`jmp` 兜底、`pre=nop`、最近 prologue 候选）属诚实降级标注，且三套窗口结论一致，**判定成立**。

### 2.3 全段正控 11 / 负控 4

操作数级（与 AW、`lead_recalc` 一致）：

```text
正控 11: 0x40d010 0x40d030 0x40d050 (fld qword [0x7e1950])
         0x40d1b2 [0x87f7e8]=0x7e1964   0x40d1bc [0x884d00]=0x7e195c
         0x40d295 [ebx]=0x7e1964        0x40d29b [ebx+0x5518]=0x7e195c
         0x5bda4a [esi]=0x7e1964        0x5bda68 [esi+0x5518]=0x7e195c
         0x5be0ad [ebp]=0x7e1964        0x5be0b4 [ebp+0x5518]=0x7e195c
负控 4:  0x410822 0x410975 0x4109cd 0x410c3d (mov [reg],0x7e2000)
```

两处必须记录的**复算陷阱**（不推翻卡面数字，但复算方法不同会得到不同数）：

- 若改用「dword 字节直搜」，正控仍得 11（命中偏移比指令地址 +2~+6，即 imm32 字段本身），**负控会得 6**：多出的 `0x553e84`、`0x553f00` 落在 `mov dword ptr [esp+0x20], 0x7e`（`c7442420 7e000000`）的立即数第二字节上，**不是指令边界**（已逐条解码确认非指令起点）。故「4」是操作数级正确值，「差值 7」只在操作数级成立。
- AW 的数值 token 正则含十进制分支（`-?\d+`），`lead_recalc` 只含十六进制分支；实测两者对正控命中集合完全一致（`identical=True`），无隐性差异。

`0x5bda80` 自身在 `.text` 内作为 4 字节字面值出现 **0** 次；全文件仅 1 次，位于 `.rdata`（file offset `0x3e19ac` → VA `0x7e19ac`）。这与「无宿主函数把 `0x5bda80` 当字面地址用」互相印证。

### 2.4 写点四字节与边界字节

| 项 | 实测字节 | 解码 |
|---|---|---|
| `0x5be0ad` | `c7450064197e00c78518…` | `mov dword ptr [ebp], 0x7e1964` |
| `0x40d1b2` | `c705e8f7870064197e00` | `mov dword ptr [0x87f7e8], 0x7e1964`（唯一全局写） |
| `0x40d295` | `c70364197e00c7831855` | `mov dword ptr [ebx], 0x7e1964` |
| `0x5bda4a` | `c70664197e0088865c55` | `mov dword ptr [esi], 0x7e1964` |
| 入口 `0x5bdf70` | `83ec3053558be956…` | `sub esp,0x30; push ebx; push ebp; mov ebp,ecx; push esi; push edi` |
| 函数尾 `0x5be6b8` | `5f5e5d5b83c430c20400` | `pop edi/esi/ebp/ebx; add esp,0x30; ret 4` |

`ret 4` 已复算成立（`c2 04 00`）。**注意：主会话 `lead_recalc.py:101` 对 `0x5be6bf` 只读 2 字节（`rd(0x5be6bf,2)`），Capstone 输出 `NONE`（`lead_recalc.txt` L68），因此该卡并未真正验证 `ret 4`——该条由本卡独立确认。** 入口 `this` 来源链亦已复算：`0x5bdf75 8be9 mov ebp,ecx`。

### 2.5 `0x5be128..0x5be135` 槽读取链

```text
0x5be128 8b4500      mov eax,[ebp]        0x5be12d ff5058  call [eax+0x58]
0x5be130 8b5500      mov edx,[ebp]        0x5be135 ff5260  call [edx+0x60]   <- 卡面重点
0x5be138 8b4500      mov eax,[ebp]        0x5be150 ff5070  call [eax+0x70]
```

字节整体 `8b45008bcdff50588b55008bcdff5260` 与卡面完全一致。写点后到函数尾：`[ebp+0]` 的重装载恰 3 条（`0x5be128/0x5be130/0x5be138`）；`ebp` 寄存器被写 0 次；对 `[ebp+0]` 的写除写点本身外 0 次（即写后未被覆盖）。`call [mem]` 18 条，与 raw L466 一致；`mov reg,[mem]` **97** 条（raw L368），非卡面的 76。

---

## 3. 第 2 项：槽读取候选归类与边界声明

**归类本身可接受。** 卡面定义的「写对象字段 + 写后同函数内 `mov reg2,[同一内存]` / `call [reg2+disp]`」正向条件被逐字节满足，`disp=0x60` 属卡面重点集，因此称其为「槽读取候选」是判据内的命名，不是结论升级。

**边界声明充分。** §5-L97 与 §9-L132 同时给出三重限定：(a)「静态只能证明取该字段值作 vptr、调用其 +0x60 槽的结构成立」；(b)「不能证明运行期 `edx` 此刻仍等于 `0x7e1964`」；(c)「不据此单独推翻既有 UNDETERMINED」。实测写点到 `0x5be130` 之间确有 4 次 `call 0x6cf240`（`0x5be0d9/0x5be101/0x5be112/0x5be123`）与 1 次间接 `call [eax+0x58]`（`0x5be12d`），别名改写风险客观存在，故该限定必要且正确。

**两处需要更正的细节（不影响 PASS，但必须记录）：**

1. **表长断言错误。** §5-L97「槽 `0x60/4=24`，超出 `0x7e1964` 16 项表（偏移 0..0x3c）」与实测不符：从 `0x7e1964` 起连续 **55** 个 dword 全部落在 `.text`（`0x4f4240, 0x40d230, …, 0x7e1a3c`），slot 0x48=`0x5bda80`、0x50=`0x5bdaa0`、0x58=`0x565aa0`、**0x60=`0x565bc0`**、0x70=`0x653f50` 全部是合法 `.text` 地址。因此「0x60 越界」不成立，该句应删改。
2. **该链指向的槽不是 `0x5bda80` 所在槽。** slot `+0x48`（`0x7e19ac`）= `0x5bda80`；`+0x60` = `0x565bc0`。即使运行期 `edx==0x7e1964` 成立，`call [edx+0x60]` 调用的也是 `0x565bc0`，**无法解释 12 条直接 `call 0x5bda80`**。AW 卡 L135 已明确拒绝这种关联，AX 亦未主张，判定为未过度解读；但建议在卡面加一句「该链与 `0x5bda80` 入边无因果」，以免下游误引。
3. 反向机制探针（本轮新增）：全 `.text` 存在 **929** 条 `call [reg+0x48]`（即按 vtable slot `+0x48` 分派、目标可为 `0x5bda80` 的形态），其中落在 12 个宿主窗口内的为 **0** 条。这从侧面支持 AW 的「宿主内无槽读取」结论，也说明若真有槽读取通路，其形态在二进制中并不罕见、AW 的反向证据不是「找不到同类指令」造成的。

另：§5-L97 把 `call 0x5be9b0` 列为「期间」调用，但该指令在 `0x5be0a8`，**位于写点 `0x5be0ad` 之前**；写后实际的直接调用是 4 次 `0x6cf240`。属措辞小瑕，方向不弱化结论（写后可改写来源仍在）。

---

## 4. 第 3 项：静态 → 运行期的越界表述

全文关键词扫描（`运行期`/`坐实`/`字段名`/`vptr`/`虚表`/`vtable`/`动态采样`）结果：

- `EVIDENCE_R293AW.md`：仅 L5、L11、L135 三处出现，**全部用于否定或限定**（「不能证明运行期槽读取」「不能由本机静态语料排除…但没有正向静态证据」）。无越界。
- `EVIDENCE_R293AX.md`：`vptr` 出现在 L55/L62/L66/L130，`虚表` 0 次，`vtable` 0 次，**无任何类名/字段名**（如 `+0x5518` 只写偏移不命名）。L97 显式写「不能证明运行期 `edx` 此刻仍等于 `0x7e1964`」。§7 控制块标明为合成样本，未冒充真实样本。
- `lead_recalc.txt`：无相关内容。

唯一可讨论点：「双 vptr 初始化」「第二 vptr」是对 `[this+0]=0x7e1964` / `[this+0x5518]=0x7e195c` 的结构性命名，未给出静态依据（`0x7e1964` 起 55 个 dword 全为 `.text` 指针；`0x7e195c` 下一 dword 为 `0x7fab38` 非 `.text`，故 `0x7e195c` 是单指针次级表——此依据卡面未写）。属「未注明依据的结构性标签」，非运行期断言。**判定 PASS**，建议补一句静态依据。

---

## 5. 第 4 项：正反控有效性与主会话复算独立性

### 5.1 AX 检测器控制集

raw L621–L628 与 `forensic.py:245-266` 双重复核，四项 PASS 成立：

| 控制 | 字节 | 实测 |
|---|---|---|
| 正例 | `8b45fcff5060c3` | `mov_mem=1 call_mem=1 candidates=1`，`disp=0x60 class=special exact=True` |
| 反例（直接 `call eax`） | `8b45fcffd0c3` | `call_mem=0 candidates=0` |
| 反例 2（无内存重装载） | `8bc3ff5060c3` | `mov_mem=0 candidates=0` |
| disp 变异 `0x999` | `8b45fcff9099090000c3` | `candidates=1 class=other` |

**缺失的必要负控（本轮新发现，可复现）：** 检测器用 `insn.regs_write` 清理 `loaded` 表，但 Capstone 对 `call imm` 的 `regs_write` 只含 `esp`（实测 `call 0x900008 regs_write=['esp']`），不含 cdecl 调用者保存寄存器。因此对

```text
8b5500        mov edx,[ebp]
e800000000    call 0x401000        ; 可clobber edx
ff5260        call [edx+0x60]
```

检测器仍输出 `candidates=1, stale-load`。即 §7-L119「对无栈读取/仅直接调用不误报」的措辞本身正确（那两个反例确实 0 候选），但**控制集不足以支撑「检测器可靠」的更强解读**；应补一条「中间直接调用 clobber」负控。

对本次被审结论的影响评估：3 条 `exact_reload=true` 候选的 load→call 之间无任何 `call`（`0x5be128→0x5be12d`、`0x5be130→0x5be135` 中间仅 `mov ecx,ebp`），故假阳性模式**不影响这 3 条**。但 `CANDIDATE_CHAINS=18` 中另 15 条含中间代码，其 `exact=false` 的判定同样未经 clobber 安全化，不宜作任何推论。

### 5.2 `lead_recalc.py` 独立性

- 依赖面：`sys, os, hashlib, struct, subprocess, re, bisect` + `capstone` + `pefile`。**无 `sys.path` 注入、无 `importlib`、无 `exec/eval`、无对 `_r293/**` 的导入或子进程调用**；`subprocess` 是空挂载（全文未使用）。→ **独立实现成立**，不是 import 子代理脚本。
- 但其数据源仍为 `_r281_lead/insn.tsv`（与 AW 同语料）。本轮实测该 TSV **漏 2 条 `ret`**（`0x681050`、`0x721001`，在 Capstone 中确为指令边界的 `c3`），即「共享语料」的独立性风险是真实存在的，只是这两处不在任何宿主窗口内，故对 0/12 无损。建议规则 D 记录：主会话复算与 AW 共享 TSV，仅 12 条指令走 Capstone 独立路径。
- 覆盖缺口：`lead_recalc.py` 对 AX **只复算了 4 个写点字节 + 8 条链指令 + 函数尾 2 字节**，**未复算** `mov reg,[mem]` 计数、写后覆盖计数、18 条候选、控制集。因此 AX 的「76 vs 97」错误未被规则 D 捕获；`ret 4` 也因只读 2 字节而未被验证。

---

## 6. 第 5 项：`.text` size `0x3e0000` vs `0x3df38d`

实测段表：

```text
.text   VA=0x401000  VirtualSize=0x3df38d  SizeOfRawData=0x3e0000  PtrRaw=0x1000
        VA+VS=0x7e038d   VA+RS=0x7e1000   填充区长度=0xc73 字节，非零字节=0
.rdata  VA=0x7e1000  VS=0x30074  RS=0x31000
.data   VA=0x812000  VS=0x367be4 RS=0x6c000
```

标注现状：

- `EVIDENCE_R293AW.md:29` 与 `EVIDENCE_R293AW.raw.txt:4`：`.text 0x401000..0x7e038d (size 0x3df38d, raw 0x1000)` —— 「size」明确指 `VirtualSize`，**未给 `SizeOfRawData`**。
- `EVIDENCE_R293AX`（raw L6）：`.text VA=0x401000 size=4060045` —— 十进制即 `0x3df38d`，同为 VS（脚本 `text_size = min(Misc_VirtualSize, SizeOfRawData)`）。
- `lead_recalc.txt:2`：`TEXT 0x401000 0x3e0000 0x1000` —— 打印的是 **`SizeOfRawData`** 却仍叫 `SZ`（`lead_recalc.py:20`），并以 `VA+SZ=0x7e1000` 为扫描上界。

结论：**两个值在全链路中没有一处并列出现过**，也没有任何文档说明 `0xc73` 零填充区。同一审计链一处在 `.text` 长度上取 VS、另一处取 RS，属未标注的口径不一致 → **FAIL（标注不诚实）**。影响面实测为空：填充区 3187 字节全零，Capstone 在其中解出 1594 条 `add [eax],al` 类填充指令，对 12 条 call、11 条正控、4 条负控、0/12 宿主引用**零影响**。

---

## 7. 缺陷清单（按严重度，供主会话裁决）

| # | 严重度 | 位置 | 缺陷 | 影响 | 建议 |
|---:|---|---|---|---|---|
| D1 | **重要** | `EVIDENCE_R293AX.md:71`（及 §9-L131 概述） | 「全量 `mov reg,[mem]` **76** 条」与原始输出 `MOV_REG_FROM_MEM count=97`（raw L368，MOVLOAD 行 97 条）不符 | 计数错误；下游若引用该数会错 | 改为 97，并注明统计口径 `mnemonic.startswith('mov')` 且 dst=REG/src=MEM，区间 `0x5be0ad..0x5be6bf` |
| D2 | **重要** | `EVIDENCE_R293AX.md:97` | 「`0x60/4=24` 超出 `0x7e1964` **16 项表**（0..0x3c）」 | 事实错误：实测 55 项连续 `.text` 指针，slot 0x60 合法 | 删除或改为「`0x7e1964` 起至少 55 项 `.text` 指针表，slot `+0x60`=`0x565bc0`、`+0x48`=`0x5bda80`」 |
| D3 | 中 | `EVIDENCE_R293AX.md:71` 行号引用「raw 369-444、445-462」 | 实际 MOVLOAD 369–465、INDCALL **467–484**、候选 JSON 486–503 | 引用不可用 | 更正如上 |
| D4 | 中 | `EVIDENCE_R293AX.md:40` 「入口 prologue 实测（raw 行 67-72）」 | raw 67–72 是 `0x5bdf30..0x5bdf49` 另一函数的尾部；真实 prologue 在 raw **L95–L100** | 引用不可用 | 更正如上 |
| D5 | 中 | `_r293/r293aw/lead_recalc.py:20,101` | `SZ=SizeOfRawData`（`0x3e0000`）与卡面 `0x3df38d` 口径不一致；函数尾只读 2 字节导致 `ret 4` 解码 `NONE` | 口径不一致 + 一条断言未真正验证 | 打印 `VirtualSize` 与 `SizeOfRawData` 两值；尾部读 3 字节 |
| D6 | 中 | `_r293/r293ax/forensic.py:137-176`（`analyze()`） | 未建模 cdecl 调用者保存寄存器 clobber，跨 `call` 的陈旧装载被判为候选 | 检测器有已复现假阳性模式；控制集未覆盖 | 补负控 `8b5500 e800000000 ff5260` 期望 0 候选 |
| D7 | 低 | `EVIDENCE_R293AX.md:97` | 把 `call 0x5be9b0`（`0x5be0a8`，写点**之前**）列为写后「期间」调用 | 措辞不准，结论方向不受影响 | 改为写后 4 次 `call 0x6cf240` + 1 次 `call [eax+0x58]` |
| D8 | 低 | `EVIDENCE_R293AX.md:67` | 「额外校验脚本实测 `count=0`」所指脚本未随卡交付 | 可追溯性 | 指向 `evidence.json:focus_overwrite_count`（实测 0） |
| D9 | 低 | 两份证据卡 | 「单 vptr/双 vptr」结构性标签未给静态依据 | 无越界，但依据缺失 | 补「`0x7e1964` 起 55 个 dword 全在 `.text`；`0x7e195c` 次 dword `0x7fab38` 不在 `.text`」 |
| D10 | 低 | `EVIDENCE_R293AX.md:27` | 「`ret` 31,084」实为 `ret+retf` 合计（`ret`=31059、`retf`=25） | 标签不准，数值对 | 标注 `ret+retf` |

**未被任何缺陷动摇的结论：** 12 条 `E8→0x5bda80`、0/12 宿主九表族引用、0/12 宿主负控引用、正控 11 / 负控 4、`0x5be0ad` 写点四字节、入口/函数尾边界与 `ret 4`、`0x5be128..0x5be135` 槽读取链、写后 `[ebp+0]` 零覆盖、AW 的「同值巧合、不证明运行期槽读取」判定。

---

## 8. 可复算的最小命令

### 命令 A（核心结论，单条，约 17 s，峰值内存 < 300 MB）

```bash
cd /home/t628/projects/ra2-campaign-forge && timeout 600 python3 -u - <<'PY'
import struct,re
import capstone,pefile
B='ra2bench/gamemd.exe';raw=open(B,'rb').read()
pe=pefile.PE(B,fast_load=True);ib=pe.OPTIONAL_HEADER.ImageBase
t=[s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text'][0]
VA=ib+t.VirtualAddress;VS=t.Misc_VirtualSize;RS=t.SizeOfRawData;PR=t.PointerToRawData
blob=raw[PR:PR+VS]
rd=lambda v,n: raw[PR+v-VA:PR+v-VA+n]
def rdva(v,n):
    r=v-ib
    for s in pe.sections:
        if s.VirtualAddress<=r<s.VirtualAddress+s.Misc_VirtualSize:
            p=s.PointerToRawData+r-s.VirtualAddress;return raw[p:p+n]
    return b'\0'*n
mdl=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);mdl.detail=False;mdl.skipdata=True
mdd=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);mdd.detail=True;mdd.skipdata=False
calls=[];S=[];C=[];ret=0;n=0
for a,sz,m,op in mdl.disasm_lite(blob,VA):
    n+=1
    if m=='ret':ret+=1
    if m=='call' and sz==5 and blob[a-VA]==0xe8 and ((a+5+struct.unpack('<i',blob[a-VA+1:a-VA+5])[0])&0xffffffff)==0x5bda80:
        calls.append(a);continue
    for tk in re.findall(r'0x[0-9a-f]+',op):
        v=int(tk,16)
        if 0x7e1950<=v<=0x7e19b0:S.append(a);break
        if 0x7e2000<=v<=0x7e2060:C.append(a);break
W=[(0x52bb95,0x52c40a),(0x52d9a0,0x52e817),(0x560bf0,0x560dcf),(0x560dcf,0x56117a),(0x63a5bc,0x63a758),
   (0x63a8fc,0x63aa7f),(0x63ac3d,0x63ac5a),(0x6539d0,0x653ee0),(0x685670,0x685901),(0x685dc0,0x68604c),
   (0x6863e0,0x686566),(0x686570,0x6866f8)]
print('TEXT VS=%#x RS=%#x pad=%#x pad_nonzero=%d'%(VS,RS,RS-VS,sum(1 for x in raw[PR+VS:PR+RS] if x)))
print('insns=%d ret=%d calls=%d %s'%(n,ret,len(calls),[hex(x) for x in calls]))
print('decode_ok=%s'%all((i:=next(mdd.disasm(rd(a,5),a),None)) and i.op_str=='0x5bda80' for a in calls))
print('S9=%d %s'%(len(S),[hex(x) for x in S]))
print('CT=%d %s'%(len(C),[hex(x) for x in C]))
print('host s9=%d ct=%d min_radius=%#x'%(sum(1 for l,h in W for a in S if l<=a<h),
      sum(1 for l,h in W for a in C if l<=a<h),min(min(abs(c-x) for x in S+C) for c in calls)))
print('write',rd(0x5be0ad,10).hex(),'| head',rd(0x5bdf70,10).hex(),'| tail',rd(0x5be6b8,12).hex())
print('tail_ret',[(i.mnemonic,i.op_str) for i in mdd.disasm(rd(0x5be6bf,3),0x5be6bf)])
print('chain',rd(0x5be128,0x10).hex())
fn=list(mdd.disasm(rd(0x5bdf70,0x5be6c2-0x5bdf70),0x5bdf70))
seg=[i for i in fn if i.address>=0x5be0ad]
print('reloads=[%s] callmem=%d movregmem=%d ebp_writes=%s'%(
 ','.join(hex(i.address) for i in seg if i.mnemonic=='mov' and i.operands[0].type==1 and i.operands[1].type==3
          and i.reg_name(i.operands[1].mem.base)=='ebp' and i.operands[1].mem.disp==0),
 sum(1 for i in seg if i.mnemonic=='call' and i.operands[0].type==3),
 sum(1 for i in seg if i.mnemonic.startswith('mov') and i.operands[0].type==1 and i.operands[1].type==3),
 [hex(i.address) for i in seg if 'ebp' in [i.reg_name(r) for r in i.regs_write]]))
print('vtable_run=%d slot48=%#x slot60=%#x val_7e19ac=%#x'%(
 next(k for k in range(400) if not(VA<=struct.unpack('<I',rdva(0x7e1964+4*k,4))[0]<VA+VS)),
 struct.unpack('<I',rdva(0x7e19ac,4))[0],struct.unpack('<I',rdva(0x7e19c4,4))[0],
 struct.unpack('<I',rdva(0x7e19ac,4))[0]))
PY
```

期望输出（本轮实测值，可直接比对）：`TEXT VS=0x3df38d RS=0x3e0000 pad=0xc73 pad_nonzero=0`；`insns=1392592 ret=31059 calls=12`（12 个地址见 §2.1）；`decode_ok=True`；`S9=11`；`CT=4`；`host s9=0 ct=0 min_radius=0x5c98b`；`write c7450064197e00…`；`head 83ec3053558be956…`；`tail 5f5e5d5b83c430c204009090`；`tail_ret [('ret','4')]`；`chain 8b45008bcdff50588b55008bcdff5260`；`reloads=[0x5be128,0x5be130,0x5be138] callmem=18 movregmem=97 ebp_writes=[]`；`vtable_run=55 slot48=0x5bda80 slot60=0x565bc0`。

### 命令 B（缺陷 D1/D5/D6 的直接复现）

```bash
cd /home/t628/projects/ra2-campaign-forge && python3 -u - <<'PY'
import capstone,pefile,struct
B='ra2bench/gamemd.exe';raw=open(B,'rb').read()
pe=pefile.PE(B,fast_load=True);t=[s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text'][0]
PR=t.PointerToRawData;VA=pe.OPTIONAL_HEADER.ImageBase+t.VirtualAddress
rd=lambda v,n: raw[PR+v-VA:PR+v-VA+n]
# D1: 97 vs 76
import re
print('raw_report_line:',[l for l in open('_r293/r293ax/evidence_raw.txt') if 'MOV_REG_FROM_MEM' in l][0].strip())
print('MOVLOAD_lines=',sum(1 for l in open('_r293/r293ax/evidence_raw.txt') if l.strip().startswith('MOVLOAD')))
# D5: 2-byte vs 3-byte tail decode
for n in (2,3):
    i=next(capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32).disasm(rd(0x5be6bf,n),0x5be6bf),None)
    print('tail read %d bytes ->'%n,(i.mnemonic+' '+i.op_str) if i else 'NONE')
# D6: clobber false positive
m=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32);m.detail=True
seq=list(m.disasm(bytes.fromhex('8b5500e800000000ff5260'),0x900000))
for i in seq: print('  %#x %-6s %-18s regs_write=%s'%(i.address,i.mnemonic,i.op_str,[i.reg_name(r) for r in i.regs_write]))
loaded={}
for i in seq:
    for r in list(loaded):
        if r in set(i.reg_name(x) for x in i.regs_write): del loaded[r]
    if i.mnemonic=='mov' and i.operands[0].type==1 and i.operands[1].type==3:
        loaded[i.reg_name(i.operands[0].reg)]=i.op_str
    if i.mnemonic=='call' and i.operands[0].type==3:
        b=i.reg_name(i.operands[0].mem.base)
        if b in loaded: print('  FALSE-POSITIVE candidate: call %s uses stale %s'%(i.op_str,loaded[b]))
PY
```

期望：`MOV_REG_FROM_MEM count=97` / `MOVLOAD_lines= 97`（对卡面 76 → 不符）；`tail read 2 bytes -> NONE`、`tail read 3 bytes -> ret 4`；最后一行打印 `FALSE-POSITIVE candidate`。

### 命令 C（原始字节锚点，供人工比对）

```bash
cd /home/t628/projects/ra2-campaign-forge
# 0x5be0ad -> file off 0x1be0ad ; 0x7e19ac -> file off 0x3e19ac （off = 0x1000 + VA - 0x401000）
od -A x -t x1 -j $((0x1be0ad)) -N 10 ra2bench/gamemd.exe   # 期望 c7 45 00 64 19 7e 00 c7 85 18
od -A x -t x1 -j $((0x3e19ac)) -N  4 ra2bench/gamemd.exe   # 期望 80 da 5b 00
grep -n 'MOV_REG_FROM_MEM\|CALL_MEM count\|CANDIDATE_CHAINS' _r293/r293ax/evidence_raw.txt
grep -n 'count 12\|host_s9_refs_sum\|host_control_refs_sum\|global_diff' _r293/r293aw/EVIDENCE_R293AW.raw.txt
```

实测输出：`1be0ad c7 45 00 64 19 7e 00 c7 85 18`、`3e19ac 80 da 5b 00`（即 dword `0x005bda80`）、raw L368 `MOV_REG_FROM_MEM count=97`、L466 `CALL_MEM count=18`、L485 `CANDIDATE_CHAINS count=18`、AW raw L8 `count 12`、L118/119 `/0`、L120 `7`。

---

## 9. 总评

1. **R293AW 可采信。** 「同值巧合、不证明运行期槽读取」判定在本轮三套窗口定义 + ±0x1000 半径加固 + 929 条 `call [reg+0x48]` 反向探针下均未被推翻。文档保真度良好（唯一可改进处是未列 `SizeOfRawData`）。
2. **R293AX 的核心事实可采信，派生断言需更正。** 写点语境（`[ebp]`=this+0 对象字段、非全局 `0x87f7e8`）、函数边界（`0x5bdf70..0x5be6bf`、`ret 4`）、写后 `[ebp+0]` 零覆盖、三条精确重装载链，全部逐字节复现。必须更正：`76`→`97`（D1）、「16 项表」→55 项且 slot 0x60=`0x565bc0`（D2）、三处 raw 行号（D3/D4）。
3. **「槽读取候选」不构成对 `0x7e19ac` 假设的支撑。** slot `+0x60` 指向 `0x565bc0`，slot `+0x48`（=`0x5bda80`）在该函数与 12 个宿主窗口内均无读取。AX 未主张此关联（正确），但建议卡面显式写死这一分离，防止下游误引。
4. **控制集不足一处：** 检测器存在已复现的「跨直接调用陈旧装载」假阳性（D6），控制集缺该负控；对本次 3 条精确候选无影响。
5. **规则 D 复算独立性成立，但覆盖不全 + 口径不一致：** 不 import 子代理脚本、不 shell out；但只复算字节锚点，未覆盖 AX 的计数/候选/控制集，因此未捕获 D1；`.text` 长度一处用 VS、一处用 RS（D5），需并列标注。
6. 依本卡纪律：**本审计不做四件套写入，不作最终裁决。** 上述 PASS/FAIL 均附可复算最小命令（§8），最终采信等待主会话规则 D 复算。

DONE
