# S423-R423-C EVIDENCE — C16_FLOORS 重钉后门禁现态与 C11/C7 判据复测

任务编号：S423-R423-C（recheck / hy4 / work/cn:hy4flash-free）。
取证方式：t628 静态只读；门禁**只读运行一次**（`python3 check_disc.py`，cwd=`lead/next_re_20261117_r14`），完整 stdout/stderr+exit 落 `gate_after.txt`；所有数字由一条 `oneshot.py` 一次运行输出（原始输出 `oneshot_stdout.txt`）。
只写本目录产物（`oneshot.py` / `oneshot_stdout.txt` / `gate_after.txt` / `EVIDENCE.md`）；未修改任何业务/门禁/台账/四件套文件，未改 `check_disc.py` / `DISC_RECHECK.tsv` / `DISC_UNVERIFIABLE.tsv` / `FACT_INDEX_CURRENT.md`。

- 实际轮次：__（占位，供主会话从调度结果回填）
- 实际耗时：__（占位；本轮一次取证墙钟 7 s，START=2026-12-06T07:41:59Z / END=2026-12-06T07:42:06Z）
- 是否 OVERTIME：__（占位）

## 0. 结论先行（区分观察裁定）

**R420 重钉后自洽成立，但须按「落地态」而非「拟议态」裁定，且存在两处已定位的现态漂移，均未破坏自洽：**

| 判据 | 卡面期望（R420 拟议/R422 实测口径） | 本轮实测 | 裁定 |
|---|---|---|---|
| 门禁 exit | 0 | 0 | ✅ |
| FAIL 列表 | 空 | FAIL_COUNT=0（唯一含 "FAIL" 的字串是 C11b NOTE 里的 "can never FAIL"） | ✅ |
| C16_FLOORS 项数 | R420 拟议 693；R422 落地 694 | 694 | ⚠️ 与拟议 693 不一致；与落地态 694 一致 |
| C16_FLOORS sha | R420 拟议 `bfac7c28..17b97cd`；R422 落地 `5e6bb5b8..fbbd` | `5e6bb5b87a392ebf7d1f42e980bd31bad6519824e16f771b78b76c6868b4fbbd` | ⚠️ 与拟议 sha 不一致；与脚本常量/C16d NOTE/落地态完全一致 |
| C16 348/350/474 | 13706/12664/1301 | 13706/12664/1301 | ✅ |
| C16 节数/钉数/未钉数 | R422 实测 696/694/1 | **697/694/2** | ⚠️ R422 后新增 2.708/2.709 两节（见 §3）；未钉数=2 仍在 `C16_UNPINNED_MAX=2` 内 |
| C19/C20 ok 指向 V657 | ok（54ba09d8/571709/V657） | ok（54ba09d8/571709/V657） | ✅ |
| C11 ok/fail/frozen/claims-none | 0/0/12/19 | 0/0/12/19 | ✅ |
| C7 三分支 exists/bytes=/none 自然真实行 | NOT_FOUND | NOT_FOUND | ✅ |
| R137 的 5 FAIL | 过期 | 与当前 exit=0/FAIL=0 不符 → 过期 | ✅ |

**三处差异均非重钉引入的新副作用**：①693/`bfac7c28` 是 R420 Card B 的*拟议表*（见 `_r420/S420-R420-B/EVIDENCE.md:43`、`lead/LEAD_LOCK:13509`），主会话落地时额外补钉 `2.707` 成为 694 项、sha 常量改 `5e6bb5b8..fbbd`（`COMPACT_STATE.md:17`）；②节数 696→697、未钉 1→2 是 R422 在重钉**之后**向 `R14_COMMON.md` 追加 `## 2.708`/`## 2.709` 两节所致，未钉数 2 恰等于钉上限、门禁未 FAIL；③`R14_COMMON.md` sha 由 R422 的 `c159bb6b..` 变为 `6f81e3c5..`，字节数同为 3683118、CR 同为 1081，差异来自 R422 追加的 `## 2.709` 摘要段（尾巴已含任务 2388/2389 记录）。三者都不改变「门禁自洽、0 FAIL」的结论，也未引入新的结构性缺口（hollow/deficient=0、missing=0、min margin=0）。

## 1. 五文件 sha256 / 字节数 / CR 数（一条命令一次输出）

| 文件 | 字节数 | CR 数 | sha256 |
|---|---|---|---|
| `check_disc.py` | 83024 | 0 | `e65a85bf6953832ed9847373a28ce47466d0a475c53c9b7ae32b11c5d3f7f01d` |
| `DISC_RECHECK.tsv` | 10777 | 0 | `31bdf1642bd8d10ed7ae9d310bc88242474f14c5dee39e5f214c8b5d43082314` |
| `DISC_UNVERIFIABLE.tsv` | 3014 | 0 | `5fc21cfece52f1e44525d9510c4cd2a6a08172c2b134be4686008355c4bf7f61` |
| `R129_RETRACTED.tsv` | 1557 | 0 | `7de4d96677afa37cec4490e6ddabb7b7e0e66619ac4e187f027303fffaf5b8f7` |
| `R14_COMMON.md` | 3683118 | 1081 | `6f81e3c582dd157ac6e05f1d143ca32499fb421d9b38043bcbd195f7544977fe` |
| `FACT_INDEX_CURRENT.md`（指针） | 26864 | 0 | `f766fb19d1a7e45d7768fe85a00a8b15512cde2650d32753d99d453c1b255bab` |

`DISC_UNVERIFIABLE.tsv` sha 与 `check_disc.py` 中 `FREEZE_SHA256` 常量前 16 位 `5fc21cfece52f1e4` 一致 → C11 冻结注册表未被篡改。`DISC_RECHECK.tsv` / `R129_RETRACTED.tsv` / `check_disc.py` 三项 sha 与 R422-B EVIDENCE §0 逐位相同 → 本轮期间四件套中的门禁/回跑表/撤回表未变。`R14_COMMON.md` sha 与 R422-B 记录不同（详见 §0 第③点）。

## 2. 门禁现态（gate_after.txt）

- **exit code = 0**；stdout 32 行 / stderr 0 行；耗时 5.942 s；`gate_after.txt` 2886 字节 / sha `70b8f1cb3078c6321cff2b4b3f5d38a1ed49d68a6ce447b177a8a40df62ffe3c`。
- **FAIL_COUNT=0**。全部 FAIL 行原文：无。全 stdout 唯一含 `FAIL` 字样的行是 NOTE（非真 FAIL）：
  `  NOTE  C11b loadable-registry: declared=12 rows, gap(claims-none, can never FAIL)=12 ids=[3, 4, 11, 12, 13, 14, 15, 17, 22, 26, 27, 28]`
- 关键 stdout 原文（摘要行）：
  - `C7 live-checks passed 31 ; none-skipped 0 ; shape census bytes==0, exists=0, grep==24, grepcount==3, none=0, rows==4`
  - `C8 section-exists passed 31`
  - `C10 self-check: ok(R166)`
  - `C19 fact-layer link: ok(54ba09d8/571709/R17_R131_FACTINDEX_V657)`
  - `C20 three-way ledger path: ok(R17_R131_FACTINDEX_V657)`
  - `  PASS  structure/paths/sections/self all ok ; live checks 31`
  - `[exit 0]`
- 门禁自带 BOUNDARY：`C7 verifies product file exists AND its recorded byte count; it does NOT verify that the product content supports the discipline. PASS != all 28 disciplines proven. Row-7 truth is NOT machine-verified.` → 当前 exit=0/FAIL=0 是**结构性零**，不是 28 条纪律全部验证通过。

## 3. C16_FLOORS 常量与 C16/C16b/C16d 现态

AST 解析 `check_disc.py` 中 `C16_FLOORS` 字典（`ast.literal_eval`）：

- **项数 = 694**。
- 规范化串（逐 `id:floor`，按 id 排序）sha256 = `5e6bb5b87a392ebf7d1f42e980bd31bad6519824e16f771b78b76c6868b4fbbd`，前 8 位 `5e6bb5b8`。
- 脚本内 `C16_FLOORS_SHA256` 常量 = 同一 64 hex，`MATCH=True` → 表与钉自洽；NOTE `C16d floor-table pin: 5e6bb5b87a392ebf (OK)`。
- R420 拟议值核验：`348=13706`（✅）、`350=12664`（✅）、`474=1301`（✅）；拟议 sha 前 8 `bfac7c28` 与实测 `5e6bb5b8` **不符**（`MATCH_R420_PROPOSED_SHA=False`）——该拟议 sha 属 693 项表，落地态已改为 694 项并纳入 2.707（floor=1500），见 `_r420/S420-R420-B/EVIDENCE.md:43` 与 `COMPACT_STATE.md:17`。**按调度卡要求，报告具体差异并停止对拟议值的进一步推断，不预估回填。**

C16 现态（gate NOTE 原文）：
- `  NOTE  C16 per-section floors: 697 sections measured (pinned 694), hollow/deficient 0, missing 0, unpinned 2, min margin 0`
- `  NOTE  C16d floor-table pin: 5e6bb5b87a392ebf (OK)`
- `C16_NEW_MIN=0`，`C16_UNPINNED_MAX=2`。
- section census 明细（辅助诊断）：总节数 697、钉数 694、未钉节号 `[708, 709]`、缺失钉节 0、重复节号 `[474]`（R420 已按 minwin=1301 处理）、hollow 0、min margin 0。未钉数 2 = 钉上限 2，门禁不 FAIL；与 R422 gate 的 696/694/1（未钉 `[708]`）相比，新增的是 R422 落地后追加的 `## 2.709` 节（该节位于 R14_COMMON 文末，含任务 2388/2389 摘要）。
- `C16b` / `C16c` 无独立 NOTE 行（`NOTE_PREFIX[C16b]=NOT_FOUND`、`NOTE_PREFIX[C16c]=NOT_FOUND`）；C16b 语义体现在 `C16_UNPINNED_MAX` 约束（未钉 2 ≤ 2）、C16c 语义体现在 `hollow/deficient 0, missing 0`。C16/C16b/C16d 的 NOTE 行原文见本节与 §4。

## 4. C7 / C11 / C16 / C16b / C19 / C20 的 NOTE 行原文

- C7 shape census（NOTE）：`  NOTE  C7b shape census: bytes==0, exists=0, grep==24, grepcount==3, none=0, rows==4 ; three of six shapes have ZERO rows (exists/bytes=/none are live code with no data behind them -- 31/31 passed MUST NOT be read as all shapes exercised)`
- C7 live-checks（摘要行）：`C7 live-checks passed 31 ; none-skipped 0 ; shape census bytes==0, exists=0, grep==24, grepcount==3, none=0, rows==4`
- C11 计数（NOTE）：`  NOTE  C11 col7 machine-check: ok=0 fail=0 frozen-unverifiable=12 claims-none=19`
- C11b（NOTE）：`  NOTE  C11b loadable-registry: declared=12 rows, gap(claims-none, can never FAIL)=12 ids=[3, 4, 11, 12, 13, 14, 15, 17, 22, 26, 27, 28]`
- C11 冻结注册（NOTE）：`  NOTE  C11 frozen-class registry loaded: 12 ids [1, 2, 5, 6, 7, 8, 9, 10, 18, 20, 24, 25] ; sha256=5fc21cfece52f1e4 OK`
- C18（NOTE）：`  NOTE  C18 vacuity: C17 checked=0, C11 ok=0 pinned (claims-有==frozen==12, claims-none=19) -- zero is STRUCTURAL, not incidental`
- C16：`  NOTE  C16 per-section floors: 697 sections measured (pinned 694), hollow/deficient 0, missing 0, unpinned 2, min margin 0`
- C16d：`  NOTE  C16d floor-table pin: 5e6bb5b87a392ebf (OK)`
- C19：`  NOTE  C19 fact-layer link (pointer-driven): 'lead/next_re_20261117_r14/R17_R131_FACTINDEX_V657/FACT_INDEX.tsv' sha 54ba09d8 bytes 571709 ; facts_floors EXPECT_CUR/CUR_SHA256/TOTAL_BYTES all agree`
- C20：`  NOTE  C20 three-way ledger path (runner/facts/pointer): all three resolve to '/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/R17_R131_FACTINDEX_V657/FACT_INDEX.tsv' ; C19 pointer state='ok'`
- C16b/C16c 独立 NOTE：NOT_FOUND（语义并入 C16 的 `unpinned 2` / `hollow 0 missing 0`，见 §3）。

C7 shape census 六计数（与 `C7_SHAPE_PIN={'grep=':24,'grepcount=':3,'rows=':4,'exists':0,'bytes=':0,'none':0}` 逐位一致）：`bytes==0`、`exists==0`、`grep==24`、`grepcount==3`、`none==0`、`rows==4`。
C11 四数：`ok=0`、`fail=0`、`frozen=12`、`claims-none=19`。
`DISC_RECHECK.tsv` 校验式前缀实测分布：`grep=24 / grepcount=3 / rows=4`（`exists`/`bytes=`/`none` 均 0 行）——与 C7b 六计数一致。

## 5. R14_COMMON.md 自然行复测（R422 口径）

R1 正文区按 R422 口径操作化：`## 2.x` 节从首节到文末（本轮 start=L1578 / end=L21940，共 697 节；R422 为 L1581/L21937、696 节，因 R422 追加两节导致行号整体后移 3、节数 +1）。冻结 id（来自 DISC_UNVERIFIABLE）=`[1,2,5,6,7,8,9,10,18,20,24,25]`；R129 撤回 id=`[3,4,22,27,28]`（撤回的是产物自述行，不影响 R14 规则正文自然行）。排除含 `DISC_RECHECK discipline=` / `conclusion=PASS` 的冻结摘帽/自述行。

十二 landable id 的自然行命中（排除 R129 降级行与 frozen 摘录；line 为 1-based）：

| id | 命中行数 | 自然行行号 | 原文片段 |
|---|---|---|---|
| 3 | 1 | L1875 | `⇒ **纪律 3 · 核验器必须把「未核验」单列，并让它影响退出码。** …` |
| 4 | 1 | L2009 | `**纪律 4 · 编号型锚必须落到「正文里逐字存在的标题句或表行标记」。**` |
| 11 | 2 | L2353, L2366 | `### 一 · 纪律 11 · 检查器必须 fail-closed，且必须自带控制组`；`⇒ **纪律 11 · 任何检查器上线前必须满足两件…**` |
| 12 | 1 | L2371 | `### 二 · 纪律 12 · 闭集合必须自我声明；辅助观察不可外推` |
| 13 | 1 | L2422 | `### 一 · 纪律 13 · 控制组必须覆盖**每一个**子检查，不是「至少一个」` |
| 14 | 1 | L2432 | `### 二 · 纪律 14 · 叙事必须留落盘证据，否则写成「当时观察到､未留痕」` |
| 15 | 1 | L2459 | `⇒ **纪律 15 · 当多方对同一事各执一词时…写出一个把各方混用的量分开的判别性测量。**` |
| 17 | 1 | L2522 | `⇒ **纪律 17 · 度量器必须显式排除自身产物目录与自身产物文件名…**` |
| 22 | 1 | L2721 | `⇒ **纪律 22 · 备份纪律本身会产生语料污染。** …` |
| 26 | 1 | L3142 | `⇒ **纪律 26 · 引用一个「筛选后集合」时，必须先看它自己的 why/label 分布…**` |
| 27 | 1 | L3270 | `⇒ **纪律 27 · 引用「某桶未裁」之前，先去看那张桶的清单里有没有 verdict/label 列…**` |
| 28 | 1 | L3327 | `⇒ **纪律 28 · 「用快照的清单、读当下的文件」是一种静默失配。** …` |

**12/12 均有 R1 正文自然行**（id 11 有两条自然行，其余各 1 条），与 R422-B §2 的 12/12 结论一致，绝对行号因 R422 追加节而整体 −3（如 id 3 由 L1878→L1875）。均为 active 文档行，非 R129 降级行、非冻结摘录。

C7 三分支（exists/bytes=/none）自然真实数据行：
- `exists`：`DISC_RECHECK.tsv` 数据行 = 0；R14 正文区「校验式字段写成 exists 的自然真实数据行」= **NOT_FOUND**（唯一出现 `exists` 作为校验式取值的行 L3548 是语法表头说明 `| **校验式** | \`exists\` / \`bytes=N\` / \`rows=N\` / \`none\` |`，不是某 discipline 的数据行）。
- `bytes=`：`DISC_RECHECK.tsv` 数据行 = 0；R14 自然真实数据行 = **NOT_FOUND**（0 行）。
- `none`：`DISC_RECHECK.tsv` 数据行 = 0；R14 自然真实数据行 = **NOT_FOUND**（0 行）。

三分支「自然真实行存在」与「NOT_FOUND」互斥，本轮实测取 **NOT_FOUND**；现存的只有历史观察行/语法说明行，不能算自然判据数据行（机制为活代码，改钉值即可触发 FAIL，见 R422-B §3/§4 的反证，本轮不重复设计）。

## 6. FACT_INDEX_CURRENT.md 指针复测

| 项 | 值 |
|---|---|
| 版本目录 | `R17_R131_FACTINDEX_V657` |
| 相对路径 | `lead/next_re_20261117_r14/R17_R131_FACTINDEX_V657/FACT_INDEX.tsv` |
| 声明 sha256 | `54ba09d84e44136f661a5d904a11ddd864629cd3302176f8bff8621babd0c1ef` |
| 声明字节数 | 571709 |
| realpath | `/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/R17_R131_FACTINDEX_V657/FACT_INDEX.tsv` |
| inode | 2885281 |
| 磁盘 sha256 | `54ba09d84e44136f661a5d904a11ddd864629cd3302176f8bff8621babd0c1ef` |
| 磁盘字节数 | 571709 |
| 目录一致性 | True（版本目录 `V657` 出现在 realpath 中） |
| 仍指向 V657 | True（`PTR_IS_V657=True`） |

sha/字节数/目录三项声明与磁盘逐位一致，仍指向 V657；C19/C20 gate 均 ok。**未凭任何 V658 目录升版。**

## 7. 正反控（同命令一次输出）

- **正控 C16_FLOORS 三项已知值**：`348=13706 EXPECTED=13706 MATCH=True`、`350=12664 EXPECTED=12664 MATCH=True`、`474=1301 EXPECTED=1301 MATCH=True` ✅
- **正控 C19/C20 ok 行**：`C19 fact-layer link: ok(54ba09d8/571709/R17_R131_FACTINDEX_V657)`、`C20 three-way ledger path: ok(R17_R131_FACTINDEX_V657)` ✅
- **反控 id 999999**：`DISC_RECHECK` 命中 0 行、`DISC_UNVERIFIABLE` 命中 0 行、`R14_COMMON` 纪律行命中 0 行 → `NEG_ID999999_VERDICT=NOT_FOUND` ✅
- **反控不存在路径**：`NO_SUCH_PATH_S423_R423_C` → `os.path.exists=False` → `NEG_PATH_VERDICT=NOT_FOUND` ✅

## 8. 结论表

| 项 | 现态 | 分类 |
|---|---|---|
| 门禁 exit=0 / FAIL=0 | 自洽（C16d OK、C19/C20 ok、C10 ok(R166)） | **真的验证通过**（结构/路径/节/自检层面） |
| C16_FLOORS 694 项 / sha `5e6bb5b8..fbbd` | 与脚本常量、C16d NOTE 逐位一致；348/350/474 三项与 R420 已知值一致 | **真的验证通过**（落地态自洽） |
| R420 拟议 693 项 / sha `bfac7c28..17b97cd` | 与现态不符（落地时补钉 2.707 → 694 项、sha 改 `5e6bb5b8..`） | **描述过期**（拟议值已被落地态取代，非缺陷） |
| C16 节数 697 / 钉 694 / 未钉 2（708,709） | 未钉=2 = 钉上限 2，hollow 0 / missing 0 / margin 0；R422 后新增 2.709 | **真的很了但处于边界**（未钉数已达上限，无 FAIL；需留意后续再新增节将触发 C16b FAIL） |
| C7 31/31 PASS、none-skipped 0 | exists/bytes=/none 三分支 0 数据行；31/31 来自 grep24+grepcount3+rows4 | **结构性零**（非三分支已验证） |
| C11 ok=0/fail=0/frozen=12/claims-none=19 | 12 landable id 全 claims-none/never-FAIL；18 vacuity pinned 0 | **结构性零**（12/12 有自然行候选但本轮不改表，仍冻结） |
| C18 C17 checked=0 / C11 ok=0 | gate 明确标注 STRUCTURAL | **结构性零** |
| C19/C20 三方路径 ok → V657 | sha 54ba09d8 / 571709 逐位一致，realpath/inode 可核 | **真的验证通过**（路径一致性层面；按 check_disc.py 自身边界，不证明「V657 是当前版」） |
| R137 的 5 FAIL | 与当前 exit=0/FAIL=0 不符 | **描述过期** |
| C7 三分支自然真实行 | NOT_FOUND（互斥结论取 NOT_FOUND） | **仍缺证据**（机制活、无数据） |

**总判定**：当前磁盘上的门禁表与 `check_disc.py` **确实处于 R420 重钉后的自洽状态**（exit=0、FAIL=0、C16d pin OK、C19/C20 ok→V657、C11 四数 0/0/12/19），重钉**未引入新的破坏性副作用**；仅存在两处可解释的现态漂移（拟议 693→落地 694；重钉后 R422 追加 2.708/2.709 使节数 696→697、未钉 1→2 且已达上限）。R137 的 5 FAIL 描述过期；C7/C11/C18 的零为结构性零而非验证通过；C16/C16d/C19/C20 的 ok 是可机械复算的真实验证。本轮未修改任何文件。

（占位字段见文首，供主会话从调度结果回填实际轮次/耗时/OVERTIME。）
