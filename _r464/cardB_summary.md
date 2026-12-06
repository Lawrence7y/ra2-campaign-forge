# R464-CARD-B 复核摘要（只读门禁复核，未修改任何门禁文件）

## 1. 门禁文件与运行指纹
- check_disc.py: `/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/check_disc.py` sha256=18f1d6baf12db30426dbd2ae2999e03b24d50aa501f13461ec4dfd4d340ddd0a
- DISC_RECHECK.tsv: `/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/DISC_RECHECK.tsv` sha256=31bdf1642bd8d10ed7ae9d310bc88242474f14c5dee39e5f214c8b5d43082314 lines=32
- DISC_UNVERIFIABLE.tsv: `/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/DISC_UNVERIFIABLE.tsv` sha256=5fc21cfece52f1e44525d9510c4cd2a6a08172c2b134be4686008355c4bf7f61 lines=13
- check_disc.py timeout=45s exit_code=0；C11/C11b/C12/C12b/C18 NOTE 行见证据全文。
- 门禁关键文件 sha 运行前后一致：True。
- 关键 NOTE：C11b declared=12 gap=12 ids=[3,4,11,12,13,14,15,17,22,26,27,28]；C11 ok=0 fail=0 frozen=12 claims-none=19；C7 live-checks passed 31（产物内容级判据全通过）。

## 2. 十二 id 分类（用 check_disc.py 原生 run_expr 实跑；A=本可自证却免检 / B=结构性不可验证 / C=人工裁定）
| id | 分类 | section | product | expr | col7 | run_expr_ok | R129裁定 | 理由 | 原生 detail |
|---|---|---|---|---|---|---|---|---|---|
| 3 | A | §2.14 | lead\next_re_20261117_r14\R17_R61_FACTINDEX_V58\anchor_check.txt | 'grep=池未加载\\(未核验\\)\\s+0' | '无（R129 裁定：自述行时间上不可能，已撤回声称）' | True | 是 | 原生run_expr判据通过且col7含无→本可自证却免检 | 'grep hits=1' |
| 4 | A | §2.17 | lead\next_re_20261117_r14\R17_R61_FACTINDEX_V58\anchor_check.txt | 'grep=节号体例通过\\s+15' | '无（R129 裁定：自述行时间上不可能，已撤回声称）' | True | 是 | 原生run_expr判据通过且col7含无→本可自证却免检 | 'grep hits=1' |
| 11 | A | §2.24 | lead\next_re_20261117_r14\_r38\checkC3_report.md | 'grep=控制组总判定：\\*\\*PASS' | '无（仅立条当轮自带）' | True | 否 | 原生run_expr判据通过且col7含无→本可自证却免检 | 'grep hits=1' |
| 12 | A | §2.24 | lead\next_re_20261117_r14\_r38\checkC3_report.md | 'grep=闭集合声明（纪律\\s*12①）' | '无（仅立条当轮自带）' | True | 否 | 原生run_expr判据通过且col7含无→本可自证却免检 | 'grep hits=1' |
| 13 | A | §2.25 | lead\next_re_20261117_r14\_r38\checkC3.py | 'grep=控制组（四个子检查全都要）' | '无（仅立条当轮自带）' | True | 否 | 原生run_expr判据通过且col7含无→本可自证却免检 | 'grep hits=1' |
| 14 | A | §2.25 | lead\next_re_20261117_r14\_r38\checkC3.py | 'grep=checkC3_report_FAIL\\.md' | '无（仅立条当轮自带）' | True | 否 | 原生run_expr判据通过且col7含无→本可自证却免检 | 'grep hits=1' |
| 15 | A | §2.25 | lead\next_re_20261117_r14\_r38\settle_iat.py | 'grepcount=所在节分布=3' | '无（仅立条当轮自带）' | True | 否 | 原生run_expr判据通过且col7含无→本可自证却免检 | 'grepcount 3 vs 3' |
| 17 | A | §2.26 | lead\next_re_20261117_r14\R16_MEASURE_EVID675\mev675.py | 'grepcount=out_excl=2' | '无（仅立条当轮自带）' | True | 否 | 原生run_expr判据通过且col7含无→本可自证却免检 | 'grepcount 2 vs 2' |
| 22 | A | §2.28 | lead\next_re_20261117_r14\R17_R84_T1_NARRATIVE\should_exclude.tsv | 'rows=1468 ✓(rows 1468 vs 1468)' | '无（R129 裁定：自述行时间上不可能，已撤回声称）' | True | 是 | 原生run_expr判据通过且col7含无→本可自证却免检 | 'rows=1468' |
| 26 | A | §2.34 | lead\next_re_20261117_r14\R17_R78_T1_RECLASS\files_tier_Cprime.tsv | 'rows=18712 ✓(rows 18712 vs 18712)' | '无（仅立条当轮自带）' | True | 否 | 原生run_expr判据通过且col7含无→本可自证却免检 | 'rows=18712' |
| 27 | A | §2.36 | lead\next_re_20261117_r14\R17_R81_T2_EVID\_verdicts.tsv | 'rows=1242 ✓(rows 1242 vs 1242)' | '无（R129 裁定：自述行时间上不可能，已撤回声称）' | True | 是 | 原生run_expr判据通过且col7含无→本可自证却免检 | 'rows=1242' |
| 28 | A | §2.37 | lead\next_re_20261117_r14\R17_R88_T1_SEMDEF\tier_final.tsv | 'rows=4518 ✓(rows 4518 vs 4518)' | '无（R129 裁定：自述行时间上不可能，已撤回声称）' | True | 是 | 原生run_expr判据通过且col7含无→本可自证却免检 | 'rows=4518' |

统计：A=12, B=0, C=0（合计 12）。A 中 col7 带 R129 裁定「自述行时间上不可能、撤回声称」的有 5 条（id=[3, 4, 22, 27, 28]）；其中 3/4/22/27/28 的现行产物判据可命中，但命中行本身曾遭 R129 时间不可能裁定。

## 3. 反控与一致性
- 反控 id=999 原生 run_expr ok=False detail=grep hits=0（期望 False），未误报。
- 全表 31 行 col7 分布：{'有（后续轮回跑）': 12, '无（R129 裁定：自述行时间上不可能，已撤回声称）': 5, '无（仅立条当轮自带）': 14}。
- C11b gap 常量期望 ids=[3, 4, 11, 12, 13, 14, 15, 17, 22, 26, 27, 28]（12 个），与 check_disc.py:357/361 一致。

## 4. 治理建议（不改文件）
- A 类最少改动面：仅在 DISC_RECHECK.tsv 对应行 col7 由“无”改为原生 run_expr 实跑凭证（命中行数+前2行锚点），并同步调整 check_disc.py:361 C11B_PIN_GAP 与 :357 C11_LANDABLE 移除该 id；无需改动 product 产物。
- A 中带 R129 裁定的 5 条：产物虽含命中行，但该行被裁定为事后写入、声称已撤回。若补 col7 凭证，必须同时推翻/更新 R129 裁定并给出自述行时间顺序证据，否则只看 current hit 就把它们摘帽等于绕过 R129。
- B 类无需改表：产物确无真实行，维持 frozen-unverifiable。本轮 B=0。
- 本轮是否存在“补一行即摘帽”实例：是（A 类 12 条，其中无 R129 障碍的纯免检 7 条）。

## 5. 轮次记录
- 本轮取证方式：单条 python3 命令一次性完成检索/统计/sha/运行/反控；未派子代理，未修改门禁常量。
- 首轮递归扫描门禁目录约13万文件/188GB卡住，已按精确 PID 终止；迭代修正列索引、C7 语义与 ROOT 覆盖；最终采用 AST 抽取 check_disc.run_expr 原生函数裁定，避免执行 check_disc.py 顶层 main。
- 实际轮次：共 18 次工具调用（17 次 Bash + 1 次 Read），其中有效取证终版为最后 1 次 Bash；未超申请 80 轮。
- OVERTIME：否。
