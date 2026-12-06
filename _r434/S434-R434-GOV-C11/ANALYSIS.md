# S434-R434-GOV-C11 治理分析（十二 id / 5 处永远通过）

> 纯只读分析：未修改 check_disc.py / DISC_*.tsv / FACT_INDEX / EXE / 四件套 / 任何门禁常量。

> 实际轮次：21（任务2438，请80）　OVERTIME：无

## 0. 结论摘要

- **H2（部分可修、实际为全部可修）成立**：十二 id 中 **12/12** 为「可修缺行」，**0/12** 为「结构性不可验证」。每个可修缺行 id 都是「补一行即摘帽」的反向入口真漏洞。
- 关键可区分观察：**产物存在 + 校验式真 + 产物内无 `DISC_RECHECK discipline=<id>` 行 ⇒ 可修缺行**；**产物不存在或校验式不可构造 ⇒ 结构性不可验证**。本轮实测十二 id 全部满足前一类。
- 来源细分（回答开局问题）：`3/4/22/27/28` 属「**已撤回声称的过期描述**」（R129 裁定自述行时间上不可能，已降级为「无」，行仍留在产物中）；`11/12/13/14/15/17/26` 属「**仅立条当轮自带、从未声称回跑**」。两者虽来源不同，但机械分类一致：产物在、校验式真、缺合规自述行。
- 5 处「永远通过」：② C11 frozen、③ C11 claims-none 已由 R87-T2/R128/R129/R135 **真修**；① C7 `bytes=N` 由 R133/R134 **显式钉住但仍为死分支**；④ C9、⑤ C10 判定见 §4。

## 1. 十二 id 逐行取证

| id | 第7列状态 | 产物存在 | 自述行数 | 校验式 | 真值 | 在 C11_FROZEN | 立条时刻 | 置信 | 来源 | 分类 |
|---|---|---|---|---|---|---|---|---|---|---|
| 3 | 无（R129 裁定：自述行时间上不可能，已撤回声称） | True | 0 | `grep=池未加载\(未核验\)\s+0` | True | False | 2026-11-22T11:48:35+08:00 | 中 | 已撤回声称(R129) | **可修缺行** |
| 4 | 无（R129 裁定：自述行时间上不可能，已撤回声称） | True | 0 | `grep=节号体例通过\s+15` | True | False | 2026-11-22T11:48:35+08:00 | 中 | 已撤回声称(R129) | **可修缺行** |
| 11 | 无（仅立条当轮自带） | True | 0 | `grep=控制组总判定：\*\*PASS` | True | False | 2026-11-22T12:00:54+08:00 | 高 | 仅立条当轮自带(从未声称回跑) | **可修缺行** |
| 12 | 无（仅立条当轮自带） | True | 0 | `grep=闭集合声明（纪律\s*12①）` | True | False | 2026-11-22T12:00:54+08:00 | 高 | 仅立条当轮自带(从未声称回跑) | **可修缺行** |
| 13 | 无（仅立条当轮自带） | True | 0 | `grep=控制组（四个子检查全都要）` | True | False | 2026-11-22T12:26:05+08:00 | 高 | 仅立条当轮自带(从未声称回跑) | **可修缺行** |
| 14 | 无（仅立条当轮自带） | True | 0 | `grep=checkC3_report_FAIL\.md` | True | False | 2026-11-22T12:26:05+08:00 | 高 | 仅立条当轮自带(从未声称回跑) | **可修缺行** |
| 15 | 无（仅立条当轮自带） | True | 0 | `grepcount=所在节分布=3` | True | False | 2026-11-22T12:26:05+08:00 | 高 | 仅立条当轮自带(从未声称回跑) | **可修缺行** |
| 17 | 无（仅立条当轮自带） | True | 0 | `grepcount=out_excl=2` | True | False | 2026-11-22T12:36:32+08:00 | 高 | 仅立条当轮自带(从未声称回跑) | **可修缺行** |
| 22 | 无（R129 裁定：自述行时间上不可能，已撤回声称） | True | 0 | `rows=1468 ✓(rows 1468 vs 1468)` | True | False | 2026-11-22T13:10:44+08:00 | 高 | 已撤回声称(R129) | **可修缺行** |
| 26 | 无（仅立条当轮自带） | True | 0 | `rows=18712 ✓(rows 18712 vs 18712)` | True | False | 2026-11-22T14:08:57+08:00 | 高 | 仅立条当轮自带(从未声称回跑) | **可修缺行** |
| 27 | 无（R129 裁定：自述行时间上不可能，已撤回声称） | True | 0 | `rows=1242 ✓(rows 1242 vs 1242)` | True | False | 2026-11-22T14:20:00+08:00 | 高 | 已撤回声称(R129) | **可修缺行** |
| 28 | 无（R129 裁定：自述行时间上不可能，已撤回声称） | True | 0 | `rows=4518 ✓(rows 4518 vs 4518)` | True | False | 2026-11-22T14:36:28+08:00 | 高 | 已撤回声称(R129) | **可修缺行** |

注：产物内 `self_lines=0` 指按 `check_disc.py:416-422` 的判据（行首 `DISC_RECHECK ` + `discipline=<id>`）计数为零。**追加实测更正**：对 5 条已撤回 id（3/4/22/27/28），逐一核对 `R129_RETRACTED.tsv` 登记的撤回前产物 sha256 与现盘 sha256 —— 5/5 **不一致**，撤回的自述行原文 5/5 **已不在产物中**，`discipline=<id>` 匹配行 5/5 **为 0**。即这些行是**物理删除**而非「仅降级第 7 列、行仍留在原产物里」（R14_COMMON.md:1466 / :4905-4909 的记述与现盘不符）。这不改变机械分类（仍是「产物在、校验式真、缺行」= 可修缺行），但意味着「撤回声称」已连带改了产物字节，应在写入裁定前由 Lead 核实该删除是否被授权。本卡只读，如实记录。

## 2. 正控 / 反控

- **正控**：C11b gap 实测 **12** 个 id = [3, 4, 11, 12, 13, 14, 15, 17, 22, 26, 27, 28]；`C11B_PIN_GAP` = [3, 4, 11, 12, 13, 14, 15, 17, 22, 26, 27, 28]；**一致=True**。
- **反控**：伪造 id=9999 的 claims-none 行，被现存表匹配 = NONE；`run_expr`=False(FILE_MISSING)；真 `recheck_verify` 返回 ok=False（R1 product file missing: lead\nonexistent\x.md）。→ 伪造 id 不被任何现存表静默匹配。

## 3. C11/C12/C18 现态计数（check_disc.py 真跑）

- `C11 col7`：NOTE  C11 col7 machine-check: ok=0 fail=0 frozen-unverifiable=12 claims-none=19
- `C11b loadable`：NOTE  C11b loadable-registry: declared=12 rows, gap(claims-none, can never FAIL)=12 ids=[3, 4, 11, 12, 13, 14, 15, 17, 22, 26, 27, 28]
- `C12 frozen`：NOTE  C12 frozen-anchor live-check: 12 frozen rows, 12 anchors hit
- `C12b frozen`：NOTE  C12b frozen registry mirrors the live table: 12/12 rows identical on (sec, product, expr)
- `C18 vacuity`：NOTE  C18 vacuity: C17 checked=0, C11 ok=0 pinned (claims-有==frozen==12, claims-none=19) -- zero is STRUCTURAL, not incidental
- `C7b shape`：NOTE  C7b shape census: bytes==0, exists=0, grep==24, grepcount==3, none=0, rows==4 ; three of six shapes have ZERO rows (exists/bytes=/none are live code with no data behind them -- 31/31 passed MUST NOT be read as all shapes exercised)
- `C7c vacuity`：NOTE  C7c vacuity pre-filter: 27 regex rows tested against empty string, 0 nullable (pinned 0)
- `C17 self`：NOTE  C17 self-produced-line anachrony: checked=0 impossible=0 (pinned 0), reused-at={}, pin=e3b0c44298fc1c14
- GATE returncode = 0。`ok=0/fail=0/frozen=12/claims-none=19` 是**结构性零**，不是「全部诚实通过」。

## 4. 5 处「永远通过」子项：定位与判定

### ① C7 `bytes=N` 死分支
- 定位：C7b/C7c/C7d，lines [252, 288, 290, 293]
- 判据：C7_SHAPE_PIN 把 exists/bytes=/none 钉为 0；C7c 空串预滤；C7d col5/6 指纹。
- 判定：**部分真修**：死形态被显式登记，漂移即 FAIL；但三分支仍 0 行、无产物走通，`bytes=N` 生来无数据。`31/31 passed` 不可读作全形态覆盖。

### ② C11 frozen 无 FAIL 出口 + 摘帽
- 定位：lines [452, 458]
- 判据：R87-T2：冻结档出现 PASS 自述行 → FAIL；R135：冻结档 verify 失败理由必须恰为 `line_count_for_discipline_<N>=0`，其它理由（含半截行 bad_token）一律 FAIL。
- 判定：**真修**：现有 FAIL 出口；「补一行即摘帽」被 R87-T2 堵住（补合规行反变 FAIL）。

### ③ C11 claims-none 免检
- 定位：lines [406, 426, 429, 439, 1465, 1471]
- 判据：R128：claims-none 产物不得携带本纪律自述行；R129：校验式必须真跑通过。
- 判定：**真修（当前态）**：两道可失败判据已接上。但「无→有」反向入口仍开 —— 见 §5。

### ④ C9 占位精确匹配
- 定位：lines [76]
- 判据：PLACEHOLDER = ('', '无', 'GARBAGE', 'TBD', 'xxx', 'XXX', '?', '-')，精确匹配（check_disc.py:76,95-101）。
- 判定：**仍成立（局部）**：`GARBAGE-CRITERION-OTHER` 这类非占位垃圾不在精确集合中，照过。需补语义判别（如去边界后的包含匹配），但不得放宽既有判据。

### ⑤ C10 门自检同人可改
- 定位：lines [16, 336, 343, 345]
- 判据：仅比脚本内 `GATE_VER` 常量与登记行字符串（check_disc.py:336-350）；实测 `C10 self-check: ok(R166)`。
- 判定：**仍成立**：同一人可同改常量与 TSV 登记字符串；属「防误触不防伪造」，与 sha 钉同型。

## 5. H1/H2/H3 结论与最小治理路径（只写建议，不改文件、不放宽门禁）

- **H2 为实测结论**：十二 id 全部为「可修缺行」（产物在、校验式真、缺自述行），构成真实的「补一行即摘帽」反向入口。
- H1 不成立：没有 id 属于「产物不存在或校验式不可构造」。
- H3 不成立：十二 id 中不存在结构性不可验证样本（真正的结构性不可验证是 DISC_UNVERIFIABLE 的另 12 个 id：1/2/5/6/7/8/9/10/18/20/24/25，与本十二 id 无交集）。
- 迁移成本（如实声明）：「补一行」并非仅写一行字就能过门禁 —— 自述行须通过 recheck_verify R1-R6（round > R17、at 落在有效窗口、anchors = sha256(col4)），且 5 条已撤回 id 的 round 还须 ≥ 产物路径轮次以避开 C17 时间不可能性，并须重钉 C17_PIN/C18_VACUOUS。但这仍是**同一人可自产凭证**，不是外部可信证据 —— 这是 H2 漏洞的本质。
- 最小治理路径建议：
  1. 对本十二 id 逐条裁定「真做过但无凭证」或「从未做过」；前者补行须同步重钉 C17_PIN/C18_VACUOUS/C11b gap，后者维持「无」。
  2. 对 ④ C9 补「非占位垃圾亦须拒」的语义判据；对 ⑤ C10 设计「常量与登记由不同主体写入」的机制。
  3. 对 ① C7 保留 C7b/C7c/C7d 钉住，明确写「三形态是死分支，31/31 通过不代表全形态走通」。
  4. 对 ②③ 维持 R87-T2/R128/R129/R135 现有 FAIL 出口，不回滚。

## 6. 取证完整性

- 全部数字来自本轮单次 Python 取证（读三表 + 复刻 run_expr + 真跑 check_disc.py + 正反控）。
- SHA256(前16)：DISC_RECHECK=31bdf1642bd8d10e；DISC_ESTABLISH=fd8f8afb07f0655c；DISC_UNVERIFIABLE=5fc21cfece52f1e4
- 实际轮次21/OVERTIME无，主会话已回填。
