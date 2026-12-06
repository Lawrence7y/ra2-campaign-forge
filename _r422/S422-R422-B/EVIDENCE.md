# S422-R422-B EVIDENCE — C11 十二永不 FAIL 与 C7 三死分支的自然真实行判据设计

任务编号：S422-R422-B（worker / hy4 / work/cn:hy4flash-free）。
取证方式：t628 静态只读核对；门禁**只读运行一次**（`python3 check_disc.py`，cwd=`lead/next_re_20261117_r14`），完整 stdout/stderr+exit 落 `gate_before.txt`。
只写本目录产物；未改任何业务/门禁/台账/四件套文件，未改 `DISC_RECHECK.tsv` / `DISC_UNVERIFIABLE.tsv` / `check_disc.py`。

- 实际轮次：10（调度结果任务2389） 
- 实际耗时：1.62min（调度结果 elapsed_sec=97） 
- 是否 OVERTIME：无 OVERTIME（调度结果 overtime_note 为空） 

## 0. 文件 sha256 自检（单条 python3 命令一次输出）

| 文件 | 行数 | sha256 |
|---|---|---|
| `R14_COMMON.md` | 21937 | `c159bb6b0723df089f414b4b45ff892c492ded4eeef2e9506cd348cb0e16f2e9` |
| `DISC_RECHECK.tsv` | 32 | `31bdf1642bd8d10ed7ae9d310bc88242474f14c5dee39e5f214c8b5d43082314` |
| `DISC_UNVERIFIABLE.tsv` | 13 | `5fc21cfece52f1e44525d9510c4cd2a6a08172c2b134be4686008355c4bf7f61` |
| `R129_RETRACTED.tsv` | 6 | `7de4d96677afa37cec4490e6ddabb7b7e0e66619ac4e187f027303fffaf5b8f7` |
| `check_disc.py` | 1859 | `e65a85bf6953832ed9847373a28ce47466d0a475c53c9b7ae32b11c5d3f7f01d` |
| `gate_before.txt`（本轮落盘） | — | `d102b8cab668b320a94656248b1d682da680b011da96c35d535312aeede9c3d2` |

冻结 id（DISC_UNVERIFIABLE）= `[1, 2, 5, 6, 7, 8, 9, 10, 18, 20, 24, 25]`；R129 撤回 id = `[3, 4, 22, 27, 28]`。
「R1 规则正文区」按 `R14_COMMON.md` 的 `## 2.x` 纪律区操作化定义：起点 L1581（`## 2.7 …`），至文末 L21937，共 696 个 `## 2.x` 小节；全部候选行均落在该区（active 文档行）。冻结摘帽行（含 `DISC_RECHECK discipline=`/`R129`/`自述行` 字样）已排除。

## 1. 门禁结果摘要（gate_before.txt）

- **exit code = 0**（stdout 32 行 / stderr 0 行，耗时 3.296 s）。
- **FAIL 列表：无真 FAIL**。全 stdout 中唯一含 `FAIL` 字样的是 NOTE：`C11b loadable-registry: declared=12 rows, gap(claims-none, can never FAIL)=12 ids=[3,4,11,12,13,14,15,17,22,26,27,28]`。
- C7 状态：`C7 live-checks passed 31 ; none-skipped 0 ; shape census bytes==0, exists=0, grep==24, grepcount==3, none=0, rows==4`；三分支 exists/bytes=/none 实测 **0 行数据**，31/31 PASS 是**结构性零**。
- C11 状态：`C11 frozen-class registry loaded: 12 ids […] OK`；`C11 col7 machine-check: ok=0 fail=0 frozen-unverifiable=12 claims-none=19`。
- C18 状态：`C18 vacuity: C17 checked=0, C11 ok=0 pinned (claims-有==frozen==12, claims-none=19) -- zero is STRUCTURAL, not incidental`。
- C19/C20：`C19 fact-layer link: ok(54ba09d8/571709/R17_R131_FACTINDEX_V657)`；`C20 three-way ledger path: ok(R17_R131_FACTINDEX_V657)`。
- 门禁自带 BOUNDARY 声明：`C7 verifies product file exists AND its recorded byte count; it does NOT verify that the product content supports the discipline. PASS != all 28 disciplines proven.` ⇒ 当前 exit=0/FAIL=0 确为结构性零，非验证通过。

## 2. 十二个 landable id 逐条自然行核（R1 正文区，排除 R129 撤回行与冻结 id 行）

每 id 首列定义行 = 唯一「规则正文定义句」（`**纪律 N ·` 或 `### 一/二 · 纪律 N ·`），与 `DISC_RECHECK.tsv` 第 3 列「可执行判据（逐字截取）」逐字相符 ⇒ 路径/字节/行号组合可由当前文件机械重算（`grep=` 逐字标记，行号现场可复算）。均为 active 文档行，非冻结摘帽行；R129 撤回影响的是**自述行**（产物 `anchor_check.txt` / `should_exclude.tsv` / `_verdicts.tsv` / `tier_final.tsv` 里的 `DISC_RECHECK discipline=N ... conclusion=PASS` 自报行），**不影响 R14_COMMON 中规则正文的自然行**。

| id | 定义行号（唯一自然行） | 原文片段 | active | DISC_RECHECK 校验式（机械复算入口） | 其他命中行（≤3） |
|---|---|---|---|---|---|
| 3 | L1878 | `⇒ **纪律 3 · 核验器必须把「未核验」单列，并让它影响退出码。**…「没测到」不等于「测了且通过」。` | 是 | `grep=池未加载\(未核验\)\s+0` → `R17_R61_FACTINDEX_V58/anchor_check.txt` | L1930, L4547, L4559 |
| 4 | L2012 | `**纪律 4 · 编号型锚必须落到「正文里逐字存在的标题句或表行标记」。**` | 是 | `grep=节号体例通过\s+15` → 同上 anchor_check.txt | L3981, L4191, L4856 |
| 11 | L2356 | `### 一 · 纪律 11 · 检查器必须 fail-closed，且必须自带控制组` | 是 | `grep=控制组总判定：\*\*PASS` → `_r38/checkC3_report.md` | L2369, L3364, L3384 |
| 12 | L2374 | `### 二 · 纪律 12 · 闭集合必须自我声明；辅助观察不可外推` | 是 | `grep=闭集合声明（纪律\s*12①）` → `_r38/checkC3_report.md` | L5248, L5776 |
| 13 | L2425 | `### 一 · 纪律 13 · 控制组必须覆盖**每一个**子检查，不是「至少一个」` | 是 | `grep=控制组（四个子检查全都要）` → `_r38/checkC3.py` | （仅 1 条） |
| 14 | L2435 | `### 二 · 纪律 14 · 叙事必须留落盘证据，否则写成「当时观察到､未留痕」` | 是 | `grep=checkC3_report_FAIL\.md` → `_r38/checkC3.py` | （仅 1 条） |
| 15 | L2462 | `⇒ **纪律 15 · 当多方对同一事各执一词时…写出一个把各方混用的量分开的判别性测量。**` | 是 | `grepcount=所在节分布=3` → `_r38/settle_iat.py` | L2640 |
| 17 | L2525 | `⇒ **纪律 17 · 度量器必须显式排除自身产物目录与自身产物文件名；否则「规模数」会随「跑过几次」变化。**` | 是 | `grepcount=out_excl=2` → `R16_MEASURE_EVID675/mev675.py` | L2725 |
| 22 | L2724 | `⇒ **纪律 22 · 备份纪律本身会产生语料污染。** 滚动备份必须落在**被测根之外**…` | 是 | `rows=1468 ✓(rows 1468 vs 1468)` → `R17_R84_T1_NARRATIVE/should_exclude.tsv` | L2579, L3309, L3313 |
| 26 | L3145 | `⇒ **纪律 26 · 引用一个「筛选后集合」时，必须先看它自己的 why/label 分布：兜底占比是多少？**` | 是 | `rows=18712 ✓(rows 18712 vs 18712)` → `R17_R78_T1_RECLASS/files_tier_Cprime.tsv` | L3155, L3157, L3168 |
| 27 | L3273 | `⇒ **纪律 27 · 引用「某桶未裁」之前，先去看那张桶的清单里有没有 verdict/label 列，并数一遍分布。**` | 是 | `rows=1242 ✓(rows 1242 vs 1242)` → `R17_R81_T2_EVID/_verdicts.tsv` | L3339, L3554 |
| 28 | L3330 | `⇒ **纪律 28 · 「用快照的清单、读当下的文件」是一种静默失配。** 清单与内容必须**同一时刻**取；` | 是 | `rows=4518 ✓(rows 4518 vs 4518)` → `R17_R88_T1_SEMDEF/tier_final.tsv` | L3554 |

结论：**12/12 在 R1 规则正文有唯一自然行，且逐字匹配 DISC_RECHECK 的「可执行判据」列，路径/行号可机械重算 ⇒ 全部具备「自然判据候选」资格。** R129 撤回的只是自述行（claims 的成立时间证据），不是规则正文自然行。

## 3. C7 三死分支 exists / bytes= / none 的自然真实行候选（排除冻结摘帽行）

| 分支 | 候选行号 | 原文片段 | 性质判定 |
|---|---|---|---|
| `exists` | R14 L2578 / L2585 / L3622 / L3631 | `\| 仍用 exists \| 0（纪律 1/2/9 我已改 grep=…） \|`；`C7 的 exists 分支：isfile 为真即 return True，✓(N B) 注解被 split(' ') 丢弃 ⇒ 只核「文件在」` | **观察到的是历史使用状态（0 行）与代码语义，不是 DISC_RECHECK 数据行**；没有一行把某 discipline 的校验式写成 `exists=`，故「自然真实行存在」与「NOT_FOUND」互斥结论取后者：**自然数据行 NOT_FOUND** |
| `bytes=` | R14 L4918 / L6106 | `C7 bytes=N 全表 0 行使用 —— 死分支（实测只有 grep:21、grepcount:3、rows:4）`；`28 行校验式前缀实测 grep=21 / grepcount=3 / rows=4 / bytes=0 ⇒ 确实无人使用，但从不是死代码` | 同上：有描述行、无 `bytes=` 数据行 ⇒ **自然数据行 NOT_FOUND** |
| `/none` | R14 L13915 / L13984 / L11832 | `C7 三死分支 exists/bytes=/none 仍各 0 行`；`hy4 审计员称三键是惰性键……我把 exists 从 0 改成 1，门禁 exit 1 ⇒ 三键是决策相关的` | 同上：有观察/裁决叙述、无 `none` 数据行 ⇒ **自然数据行 NOT_FOUND** |

`DISC_RECHECK.tsv` 全 32 行校验式前缀实测分布：`grep=21 / grepcount=3 / rows=4 / bytes=0 / exists=0 / none=0`，与门禁 C7b shape census 完全一致。**C7 三分支：自然真实数据行不存在（NOT_FOUND）；现存的只有历史观察行，不能算自然判据候选。** 但注意 L11832 的反证：三键并非惰性键——把 exists 钉值从 0 改 1，门禁 exit 1 并打印 `C7b shape census drifted`，说明三键是**决策相关**的活代码，缺的是数据而非机制。

## 4. 判据草案表（只设计不改表）

### 4.1 十二 id 的可机械复算 FAIL 条件草案

统一草案（对每个 id N）：以 R14_COMMON 定义行 `纪律 N ·` 的逐字字符串为锚，取 `DISC_RECHECK.tsv` discipline=N 行的产物路径 P 与校验式 C；每次运行先断言定义行在 §2 正文区恰好命中 1 次（行号现场重算），再对 P 执行 C：
- `grep=` / `grepcount=` 类：锚命中计数 != C 指定值 ⇒ FAIL（如 id 3/4/11/12/13/14/15/17）。
- `rows=` 类：产物行数 != C 指定值 ⇒ FAIL（如 id 22/26/27/28）。
- 任一断言失败必须影响 exit code（纪律 11 fail-closed），不得计入 claims-none。

逐 id 复算入口见第 2 节表最后一列。前缀例外（历史 R129）：id 3/4/22/27/28 的**自述行**已撤回，草案**不得**把自述行当作执行证据；只以 R14 自然行 + 产物当前内容复算为准。若严格按「撤回后无有效自述、产物校验式无当前执行证据」裁定，则这 5 个 id 的自然判据候选为**定义行级候选（有）**、产物级验证**仍缺当前证据**；其余 7 个 id（11/12/13/14/15/17/26）为完整候选。

### 4.2 C7 三分支

- 三分支各有活代码机制（L11832 反证：改钉值即可触发 FAIL），但当前 DISC_RECHECK 0 行使用 ⇒ **仍缺证据**：需某 discipline 行的校验式字段实际写成 `exists` / `bytes=N` / `none` 之一并有对应产物，才能从「结构性零」变成有真实 FAIL 语义；本轮不改表，仅登记缺口。

## 5. 正反控（同命令一次输出）

- **正控**：gate NOTE `C11b loadable-registry: ids=[3, 4, 11, 12, 13, 14, 15, 17, 22, 26, 27, 28]` 可枚举十二 id；`C19 fact-layer link: ok(54ba09d8/571709/R17_R131_FACTINDEX_V657)`、`C20 three-way ledger path: ok(R17_R131_FACTINDEX_V657)` 均 ok。✅
- **反控 id 999999**：在 DISC_RECHECK.tsv 0 命中、DISC_UNVERIFIABLE.tsv 0 命中（R14_COMMON 上下文 4 命中均为 `bytes=999999` 占位示例，非 discipline 行）⇒ 不存在判定成立。
- **反控路径**：`lead/next_re_20261117_r14/NO_SUCH_PATH_S422R422B` → `os.path.exists = False` ⇒ 不存在判定成立。✅

## 6. 结论表

| 对象 | 自然判据候选 | claims-none/never-FAIL 现状 | 描述是否过期 |
|---|---|---|---|
| C11 id 11/12/13/14/15/17/26（7 个） | 有（定义行 + 校验式完整） | 仍冻结为 claims-none/never-FAIL（本轮不改表） | R137 的 5 FAIL 描述过期（当前 exit=0/FAIL=0） |
| C11 id 3/4/22/27/28（5 个，R129 撤回自述） | 有定义行级候选；产物级当前执行证据仍缺 | 维持 claims-none/never-FAIL，仍缺证据 | 同上 |
| C7 `exists` / `bytes=` / `/none` | 无自然真实数据行（NOT_FOUND）；机制活但无数据 | 结构零，gate 31/31 PASS 不可解读为三分支已验证 | 历史「三键惰性」说法被 L11832 反证，已过期 |
| C11 冻结 12 id（1/2/5/6/7/8/9/10/18/20/24/25） | 不适用（本轮范围外） | frozen-unverifiable=12 | — |
| C18 | 不适用 | vacuity pinned：C17 checked=0、C11 ok=0（结构性零） | gate 已明确标注 STRUCTURAL |

**总判定**：十二个 landable id **全部**在 R1 规则正文存在唯一自然行，具备脱离 claims-none 的候选资格（其中 5 个因 R129 撤回产物自述行，产物级证据仍缺）；C7 三分支**自然真实数据行 NOT_FOUND**，只有历史观察行与活机制反证，仍缺真实 FAIL 数据。门禁当前 exit=0/FAIL=0 为结构性零；R137 的 5 FAIL 描述过期。本轮未修改任何受保护文件。

（占位字段见文首，供主会话从调度结果回填实际轮次/耗时/OVERTIME。）
