# S451-R451-B · C11 十二 id 最小补写路径只读复核 · EVIDENCE

任务编号：S451-R451-B（executor / hy4）。执行卡：`lead/next_re_20261117_r14/_cards/S451-R451-B.md`。
性质：只读核对 + 轻量复算。临时探针全部写在 `/tmp` 并跑完即删；**未修改任何被检查文件**（含 `DISC_RECHECK.tsv`、`check_disc.py`、门禁常量、四件套）。

## 结论（一句话）

R449 给出的十二 id（3/4/11/12/13/14/15/17/22/26/27/28）最小补写路径，**用 R065 窗口内自述行方式实跑 `verify_recheck_line` 全部 12/12 返回 True**；反控 5/5 返回 False。故从 `verify_recheck_line` 这一判据看，「全部可按最小路径补写」成立，无需额外证据。但有一个必须显式声明的边界：id 22/26/27/28 的产物路径最小轮次分别为 R84/R81/R88（>65），`verify_recheck_line` 不检查路径轮次，所以 R065 行过该 verifier；而**主门禁 `check_disc.py` 的 C17a 会按路径下界判这类行「时间上不可能」**——要同时过 C17a，这些 id 的自述行 round 须取 `>= 路径min` 的窗口（如 R084/R081/R088）或显式重钉 `C17_PIN`/`C17_PIN_SHA256`。此边界不改变本卡所问的 verifier 结论，但会改变真正落盘时的最小补丁。

## [1] 现态复测（实测，非预估）

- `check_disc.py`：`sha256=34dcf3cc0875e5aed989db5cb0d8b611ae9c0b2e71484b9fa23bc0a58116cb52`，前 16 = `34dcf3cc0875e5ae`，`bytes=83486`。
- 运行 `python3 check_disc.py`（cwd=`lead/next_re_20261117_r14`）：`rc=0`，`FAIL=0`，`WARN=0`（尾行 `[exit 0]`）。
- `DISC_RECHECK.tsv`：非空行 `32`，数据行 `31`。
- col7 分布：
  - `无（仅立条当轮自带）` = 14
  - `有（后续轮回跑）` = 12
  - `无（R129 裁定：自述行时间上不可能，已撤回声称）` = 5
- 门禁常量现态（AST 实测）：
  - `C11_LANDABLE = {3,4,11,12,13,14,15,17,22,26,27,28}`
  - `C11B_PIN_GAP = [3,4,11,12,13,14,15,17,22,26,27,28]`；实测 LANDABLE 内 claims-无 gap 恰为同一 12 id（与钉住值一致）。
  - `C17_PIN = set()`，`C17_PIN_SHA256 = e3b0c442…b855`（空集钉）。
  - `C18_VACUOUS = {c17_checked:0, c11_ok:0, claims_you_rows:12, frozen_rows:12, claims_none_rows:19}`。
  - 实测 claims-有 id 集 = `[1,2,5,6,7,8,9,10,18,20,24,25]`（== 冻结档 12 行），这正是 C18 空转的结构性根因。
  - 门禁输出 `C11 col7 machine-check: ok=0 fail=0 frozen-unverifiable=12 claims-none=19` 与常量一致。

## [2] R449 建议路径原文摘录（来源：`_r449/S449-R449-B/result.txt` §[3]）

| id | 行号 | 产物路径(col5) | 校验式(col6) | 成因分类 |
|----|------|----------------|--------------|----------|
| 3 | L4 | `R17_R61_FACTINDEX_V58\anchor_check.txt` | `grep=池未加载\(未核验\)\s+0` | R129 撤回声称 |
| 4 | L5 | `R17_R61_FACTINDEX_V58\anchor_check.txt` | `grep=节号体例通过\s+15` | R129 撤回声称 |
| 11 | L12 | `_r38\checkC3_report.md` | `grep=控制组总判定：\*\*PASS` | 从未回跑 |
| 12 | L13 | `_r38\checkC3_report.md` | `grep=闭集合声明（纪律\s*12①）` | 从未回跑 |
| 13 | L14 | `_r38\checkC3.py` | `grep=控制组（四个子检查全都要）` | 从未回跑 |
| 14 | L15 | `_r38\checkC3.py` | `grep=checkC3_report_FAIL\.md` | 从未回跑 |
| 15 | L16 | `_r38\settle_iat.py` | `grepcount=所在节分布=3` | 从未回跑 |
| 17 | L18 | `R16_MEASURE_EVID675\mev675.py` | `grepcount=out_excl=2` | 从未回跑 |
| 22 | L23 | `R17_R84_T1_NARRATIVE\should_exclude.tsv` | `rows=1468` | R129 撤回声称 |
| 26 | L27 | `R17_R78_T1_RECLASS\files_tier_Cprime.tsv` | `rows=18712` | 从未回跑 |
| 27 | L28 | `R17_R81_T2_EVID\_verdicts.tsv` | `rows=1242` | R129 撤回声称 |
| 28 | L29 | `R17_R88_T1_SEMDEF\tier_final.tsv` | `rows=4518` | R129 撤回声称 |

产物路径均相对 `lead\next_re_20261117_r14\`，全部实测存在、校验式实跑命中（与 R449 §[3] `校验式实跑 True`、H1 裁定一致）。R449 最小路径通用形：①产物末尾补/重写本 discipline 自述行；②该行 col7 改 `有（后续轮回跑）`；③同步重钉 `C11B_PIN_GAP`/`C18_VACUOUS`（R129 类另加 `C17_PIN`）。R129 类原文还要求「声称轮次须 >= 产物路径最小轮次以过 C17」。

## [3] 三要素核对 + `verify_recheck_line` 实跑

判定器：`lead/next_re_20261117_r14/recheck_verify.py::verify_recheck_line`，直接导入真模块调用，输入为「真实 `DISC_RECHECK.tsv` 行 + 把 row[4] 指向 `/tmp` 临时产物（内含按 R065 自述行）」，跑完删临时文件。参数取自 R450 主会话复算同款：`round=R065`，`at=2026-11-22T18:41:36+08:00`。

- `ROUND_WINDOWS[65] = [2026-11-22T18:38:42+08:00, 2026-11-22T18:41:36+08:00]`（闭区间，`at` 恰等于上界）；窗口表自检 `W1..W5 ok, 28 windows, 30 snapshots, 5 dup`。
- `anchors` 用每行真实第 4 列锚逐字串重算 `sha256:…`（R5），与 R450 手法一致。
- 三要素：`round 65 > establish round 17`（全部成立）；`at > establish 落盘上界`（全部成立，最晚 est_t=14:36:28 对 id28）；`at ∈ W65`（全部成立）。

逐 id 结果（`ok` 为 `verify_recheck_line` 实测返回值）：

| id | est_round | est_t | round>est | at>est_t | at∈W65 | 路径min轮次 | verify ok |
|----|-----------|-------|-----------|----------|--------|-------------|-----------|
| 3 | R17 | 11:48:35 | True | True | True | 61 | **True** |
| 4 | R17 | 11:48:35 | True | True | True | 61 | **True** |
| 11 | R17 | 12:00:54 | True | True | True | 无 | **True** |
| 12 | R17 | 12:00:54 | True | True | True | 无 | **True** |
| 13 | R17 | 12:26:05 | True | True | True | 无 | **True** |
| 14 | R17 | 12:26:05 | True | True | True | 无 | **True** |
| 15 | R17 | 12:26:05 | True | True | True | 无 | **True** |
| 17 | R17 | 12:36:32 | True | True | True | 16 | **True** |
| 22 | R17 | 13:10:44 | True | True | True | 84 | **True** |
| 26 | R17 | 14:08:57 | True | True | True | 78 | **True** |
| 27 | R17 | 14:20:00 | True | True | True | 81 | **True** |
| 28 | R17 | 14:36:28 | True | True | True | 88 | **True** |

每条 detail 均为 `ok R1-R6; disc=<n> round=R065 at=2026-11-22T18:41:36+08:00 est<=<est_t> window=[18:38:42,18:41:36]`。**12/12 True，零 False。**

## [4] 反控（实测，全部 False）

| 反控 | 结果 | detail |
|------|------|--------|
| 伪造 id=9999，同款 R065 行 | False | `R3 no establish row for discipline 9999` |
| 窗口外 `R041` | False | `R4 no round window for R041 (unverifiable -> False)` |
| 窗口外 `R099` | False | `R4 no round window for R099 (unverifiable -> False)` |
| at 落在 W65 外（12:00:00） | False | `R3 at<=establish (…<=2026-11-22T13:10:44+08:00)` |
| anchors 错（`0`×64） | False | `R5 anchors mismatch: got … want …` |

反控成立：verifier 对「无立条行 / 无窗口轮次 / at 早于立条或窗外 / 锚不符」均 fail-closed 返回 False。与 R450 结论一致：verifier 只要求 `round>establish` 且有 `ROUND_WINDOWS` 窗口，**不要求 round 来自证据路径**——这正是 2488 的 BLOCK 为假阳性的原因。

## [5] 最终清单

**可直接按最小路径补写（按 `verify_recheck_line` 判据，全部 True）**：id `3, 4, 11, 12, 13, 14, 15, 17, 22, 26, 27, 28`（全 12）。
**需要额外证据才能过 `verify_recheck_line` 的 id**：无（`[]`）。

建议写入：col7 = `有（后续轮回跑）`；自述行（`at`/`round`/`conclusion` 固定，`anchors` 为每行真实第 4 列锚的 sha256，逐 id 如下，供直接套用）：

```
id 3  : DISC_RECHECK discipline=3 round=R065 at=2026-11-22T18:41:36+08:00 anchors=sha256:22395a6103650a4840fe208f6a00fd2ae02f14dce68fd37d9098e5917b616ffa conclusion=PASS
id 4  : DISC_RECHECK discipline=4 round=R065 at=2026-11-22T18:41:36+08:00 anchors=sha256:61a7cb58aceec89a0de2710fe207cf4fa02070a66dba98c0af1cb86713cbaf51 conclusion=PASS
id 11 : DISC_RECHECK discipline=11 round=R065 at=2026-11-22T18:41:36+08:00 anchors=sha256:ac0e7be5aa3e600b160501d4019e9c5e2da0aa4956c3cff4c8dc0da3debdf999 conclusion=PASS
id 12 : DISC_RECHECK discipline=12 round=R065 at=2026-11-22T18:41:36+08:00 anchors=sha256:b8dae3cc7a3b4d04b9e4b68ef9b83970560f6e7591277199e846bb9eb6475b5b conclusion=PASS
id 13 : DISC_RECHECK discipline=13 round=R065 at=2026-11-22T18:41:36+08:00 anchors=sha256:79768f374c70791db648189ee9be748cc00c37ab1a13e714050c1469785d939f conclusion=PASS
id 14 : DISC_RECHECK discipline=14 round=R065 at=2026-11-22T18:41:36+08:00 anchors=sha256:30c8d302b613592e593cb6dd213e92d4645142caabb3aeab488a1444656f298b conclusion=PASS
id 15 : DISC_RECHECK discipline=15 round=R065 at=2026-11-22T18:41:36+08:00 anchors=sha256:b6e2c1a9af6911d62a1a1213c2edfde7861d67fa63c93b2722cae9dae49f1b6f conclusion=PASS
id 17 : DISC_RECHECK discipline=17 round=R065 at=2026-11-22T18:41:36+08:00 anchors=sha256:9d9acaf067816037425f2546b7ea03ab12b88b95040dfd9700b4cfe2de9e85d5 conclusion=PASS
id 22 : DISC_RECHECK discipline=22 round=R065 at=2026-11-22T18:41:36+08:00 anchors=sha256:05c5e2f80851b40495523165b34a91c855588f19b2f7bc738664810c12f494ea conclusion=PASS
id 26 : DISC_RECHECK discipline=26 round=R065 at=2026-11-22T18:41:36+08:00 anchors=sha256:ed011ddd19a61a8d9f322912c8b551702686b4b0b6535103e398f03beb982fc8 conclusion=PASS
id 27 : DISC_RECHECK discipline=27 round=R065 at=2026-11-22T18:41:36+08:00 anchors=sha256:58357032f760e2862f487da66ff9948458d0177f63a0965582f5208b9e1ca16d conclusion=PASS
id 28 : DISC_RECHECK discipline=28 round=R065 at=2026-11-22T18:41:36+08:00 anchors=sha256:e394ea5dbbb4dbbc88d1d386402fc938a32ec52b5bb9c9a2e23d28325a16c28c conclusion=PASS
```

## 边界与影响面（落盘执行者必读）

1. **C17a 与 verifier 不对称**：`verify_recheck_line` 不看产物路径轮次；`check_disc.py` C17a 看（`_PATHR` 取路径最小轮次，`round < min ⇒ 时间上不可能`）。id 22/26/27/28 路径 min=84/78/81/88，R065 行过 verifier 但会被 C17a 记入不可能集合。要同时过两层，这 4 个 id 的自述行须改用 `round=R084/R081/R088` 且 `at` 落在其各自 `ROUND_WINDOWS`（R084/R081/R088 均 >65 且窗口表覆盖到 65 为止——需先确认这些轮次在 `ROUND_WINDOWS` 中是否存在；本卡只复核 R065 方案，不为它们断言替代窗口可用）。此点已在 [3] 表中逐 id 实测记录，属「需要额外决断而非额外 verifier 证据」。
2. 任一 id 由「无」改「有」会抬高 claims-有 / `c11_ok`，使 `C11B_PIN_GAP`、`C18_VACUOUS` 漂移；R129 类（3/4/22/27/28）若取 R065 行还会让 C17a 集合非空。写盘前必须由 Lead 显式重钉这些常量——本卡不改门禁、不放宽。
3. `at = R065` 窗口上界（闭区间）可复现 R450；如改 `at` 需重新落在所选 round 窗口内且严格晚于该 discipline 的立条上界。
4. 本卡未启动 `gamemd.exe`，未做 `.text` 扫描；仅文本读取 + 轻量 python 复算，符合防 OOM 红线。
