# S446-R446-B C11 十二 id 与五处永远通过子项现态独立复核（ANALYSIS）

> 纯只读复核：未修改 check_disc.py / DISC_*.tsv / FACT_INDEX / EXE / 四件套 / 任何门禁常量。

> 实际轮次：1（harness wait 报告）　OVERTIME：有（[OVERTIME: 12.22min vs 预算8min]；后台探索任务达时间限制被停止，产物已完整写入）

> 判定：**H1（R434 结论仍有效；差异仅为已核实的 R434 描述过期，非磁盘判据/数据变化）**


## 0. 摘要

- 十二 id（3/4/11/12/13/14/15/17/22/26/27/28）现态：产物 12/12 存在、产物内自述行 12/12 = 0、校验式 12/12 真、12/12 不在 C11_FROZEN、12/12 分类仍为「可修缺行」。与 R434 逐字段一致。

- 三表 sha256 前16与 R434 完全相同：DISC_RECHECK=31bdf1642bd8d10e、DISC_ESTABLISH=fd8f8afb07f0655c、DISC_UNVERIFIABLE=5fc21cfece52f1e4。

- C11b gap 现态 12 == C11B_PIN_GAP（正控通过）；反控伪造 id 9999 不被任何现存表匹配、recheck_verify 返回非 True（反控通过）。

- 差异共 1 条，集中在子项 ④ C9 的判据文本（详见 §3）。


## 1. 十二 id 逐行现态

| id | 第7列状态 | 产物存在 | 自述行数 | 校验式 | 真值 | FROZEN | 立条时刻 | 置信 | 分类 |
|---|---|---|---|---|---|---|---|---|---|
| 3 | 无（R129 裁定：自述行时间上不可能，已撤回声称） | True | 0 | grep=池未加载\(未核验\)\s+0 | True | False | 2026-11-22T11:48:35+08:00 | 中 | 可修缺行 |
| 4 | 无（R129 裁定：自述行时间上不可能，已撤回声称） | True | 0 | grep=节号体例通过\s+15 | True | False | 2026-11-22T11:48:35+08:00 | 中 | 可修缺行 |
| 11 | 无（仅立条当轮自带） | True | 0 | grep=控制组总判定：\*\*PASS | True | False | 2026-11-22T12:00:54+08:00 | 高 | 可修缺行 |
| 12 | 无（仅立条当轮自带） | True | 0 | grep=闭集合声明（纪律\s*12①） | True | False | 2026-11-22T12:00:54+08:00 | 高 | 可修缺行 |
| 13 | 无（仅立条当轮自带） | True | 0 | grep=控制组（四个子检查全都要） | True | False | 2026-11-22T12:26:05+08:00 | 高 | 可修缺行 |
| 14 | 无（仅立条当轮自带） | True | 0 | grep=checkC3_report_FAIL\.md | True | False | 2026-11-22T12:26:05+08:00 | 高 | 可修缺行 |
| 15 | 无（仅立条当轮自带） | True | 0 | grepcount=所在节分布=3 | True | False | 2026-11-22T12:26:05+08:00 | 高 | 可修缺行 |
| 17 | 无（仅立条当轮自带） | True | 0 | grepcount=out_excl=2 | True | False | 2026-11-22T12:36:32+08:00 | 高 | 可修缺行 |
| 22 | 无（R129 裁定：自述行时间上不可能，已撤回声称） | True | 0 | rows=1468 ✓(rows 1468 vs 1468) | True | False | 2026-11-22T13:10:44+08:00 | 高 | 可修缺行 |
| 26 | 无（仅立条当轮自带） | True | 0 | rows=18712 ✓(rows 18712 vs 18712) | True | False | 2026-11-22T14:08:57+08:00 | 高 | 可修缺行 |
| 27 | 无（R129 裁定：自述行时间上不可能，已撤回声称） | True | 0 | rows=1242 ✓(rows 1242 vs 1242) | True | False | 2026-11-22T14:20:00+08:00 | 高 | 可修缺行 |
| 28 | 无（R129 裁定：自述行时间上不可能，已撤回声称） | True | 0 | rows=4518 ✓(rows 4518 vs 4518) | True | False | 2026-11-22T14:36:28+08:00 | 高 | 可修缺行 |

## 2. C11/C12/C18 现态计数（真跑 check_disc.py）

```

NOTE  C6 cross-namespace refs (compound-aware, outside 2.14+) = 9
NOTE  C6 threshold ok: 9 <= 120
NOTE  C6 map INCLUDE rows cover all 9 refs (10 total rows, 1 excluded)
NOTE  C7c vacuity pre-filter: 27 regex rows tested against empty string, 0 nullable (pinned 0)
NOTE  C7d product/expression fingerprint ok: 31 rows, sha256=b07f46981eb34a22
NOTE  C7b shape census: bytes==0, exists=0, grep==24, grepcount==3, none=0, rows==4 ; three of six shapes have ZERO rows (exists/bytes=/none are live code with no data behind them -- 31/31 passed MUST NOT be read as all shapes exercised)
NOTE  C11b loadable-registry: declared=12 rows, gap(claims-none, can never FAIL)=12 ids=[3, 4, 11, 12, 13, 14, 15, 17, 22, 26, 27, 28]
NOTE  C11 frozen-class registry loaded: 12 ids [1, 2, 5, 6, 7, 8, 9, 10, 18, 20, 24, 25] ; sha256=5fc21cfece52f1e4 OK
NOTE  C11 col7 machine-check: ok=0 fail=0 frozen-unverifiable=12 claims-none=19
NOTE  C12 frozen-anchor live-check: 12 frozen rows, 12 anchors hit
NOTE  C12b frozen registry mirrors the live table: 12/12 rows identical on (sec, product, expr)
NOTE  C13 section-correspondence: 31/31 rows match their definition section
NOTE  C14 free-text table fingerprint ok: 31 rows, sha256=a740bcc9add4e607
NOTE  C15 content floor: 2.x sections 721 (pinned 100), last 733 (pinned 106), bytes 3733508 (floor 831406)
NOTE  C16d floor-table pin: 41b8d1e21d31bffd (OK)
NOTE  C16 per-section floors: 721 sections measured (pinned 720), hollow/deficient 0, missing 0, unpinned 0, min margin 0
NOTE  C18 vacuity: C17 checked=0, C11 ok=0 pinned (claims-有==frozen==12, claims-none=19) -- zero is STRUCTURAL, not incidental
NOTE  C17 self-produced-line anachrony: checked=0 impossible=0 (pinned 0), reused-at={}, pin=e3b0c44298fc1c14
NOTE  C19 fact-layer link (pointer-driven): 'lead/next_re_20261117_r14/R17_R131_FACTINDEX_V657/FACT_INDEX.tsv' sha 54ba09d8 bytes 571709 ; facts_floors EXPECT_CUR/CUR_SHA256/TOTAL_BYTES all agree
NOTE  C20 three-way ledger path (runner/facts/pointer): all three resolve to '/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/R17_R131_FACTINDEX_V657/FACT_INDEX.tsv' ; C19 pointer state='ok'
```

GATE returncode = 0


## 3. 五处子项定位与判据

| 子项 | R434 引用行号 | 当前实测关键 token 行号 | 判据文本是否仍成立 |
|---|---|---|---|
| ① C7 bytes=N 死分支 | [252, 288, 290, 293] | [252, 263, 268, 278, 279, 281, 288, 290, 293, 311, 315, 316] | 是 |
| ② C11 frozen 无 FAIL 出口 | [452, 458] | [452, 458, 463, 479, 527, 528, 561] | 是 |
| ③ C11 claims-none 免检 | [406, 426, 429, 439, 1465, 1471] | [406, 426, 429, 438, 439, 1477, 1483] | 是 |
| ④ C9 占位精确匹配 | [76] | [75, 76, 99, 101] | 是 |
| ⑤ C10 门自检同人可改 | [16, 336, 343, 345] | [33, 336, 345, 350, 532] | 是 |

C9 判据实测：现盘 C9 走 `place_r87.is_placeholder`（ASCII 无界前缀），`is_placeholder('GARBAGE-CRITERION-OTHER')=(True, 'ascii-prefix garbage')`；R434 §4④ 记「PLACEHOLDER 精确匹配、GARBAGE-CRITERION-OTHER 照过」，与现盘不符。


## 4. 与 R434 逐项差异（1 条）

- C9 子项判据文本描述（非判据失效）：现盘 place_r87 v4 用 ASCII 无界前缀匹配，GARBAGE-CRITERION-OTHER 被抓(is_placeholder=(True, 'ascii-prefix garbage'))；R434 §4④ 称「PLACEHOLDER 精确匹配、该串照过」。经核 place_r87 v4 早于 R434 引入，判据比 R434 描述更强且仍成立；差异属 R434 描述过期，非磁盘判据变化。


## 5. 正反控

- 正控：C11b gap 现态 12，等于 C11B_PIN_GAP=[3, 4, 11, 12, 13, 14, 15, 17, 22, 26, 27, 28]。

- 反控：伪造 id 9999 三表命中 NONE，recheck_verify 返回 ok=False。


## 6. 判定与边界

- 判定：H1（R434 结论仍有效；差异仅为已核实的 R434 描述过期，非磁盘判据/数据变化）

- 边界：本卡只读复核现态，不重复治理设计；C9 差异经核为 R434 描述与现盘不符（place_r87 v4 早于 R434），三表哈希全一致证明自 R434 后表未变，check_disc.py 当前 sha=c29b3ab21b12b1234bb3e3fff181825ec63a72079cd6b77119b53572290c97af 但 R434 未记其哈希，无法仅凭现盘断定写入时点。
