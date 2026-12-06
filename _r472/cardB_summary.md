# S472-R472-B 复核摘要（HY4-free，只读）

## 结论

| 问题 | 裁定 | 依据 |
|---|---|---|
| V560 CSV 引号转义是否回退 | **H1（正确实现，不应回退）**，但注意：当前 `check_disc.py`（1910 行）内 `V560` 字面命中 **0**，不存在可内存直接调用的 V560 判据；H1 由 CSV 语义正反控 + V560 历史落盘叙述共同支撑，而非当前代码执行。 | ①`csv.writer→csv.reader` 正控对含引号/逗号/换行的自然字段逐字节回环相等（True）；反控把 `""` 去转义后回读不等于原值（False）。②现盘 FACT_INDEX V657 的 F35 字段以引号包裹、内部双写 `""[未证]""`，`csv.reader(delimiter='\t')` 正确解出 5 列并把 `""` 还原为 `"`，与 csv 标准一致。③R14_COMMON L13974 记载 V560 的 F29 订正段「含 csv 回环与逐单元 diff：32 断言 0 FAIL，差分行恰 F29、差列恰 limitations、其余 54 行 × 5 列逐字节相同」，且写入后声明值 3/4 与实测 3/4 重合（不动点）。无证据显示转义与自然数据语义冲突，故不回退。 |
| F23/F35/86.19% 冻结值可重算性 | **A（不可重算，维持冻结）**。 | 底层输入 `coverage.tsv`、`function_atlas.tsv` 在 `lead/next_re_20261117_r14/` 下存在数均为 **0**；`PANEL.md`、`DELIVERY_SUMMARY.md` 全库命中 **0**；F23 五数、F35 分母、86.19% 原值均依赖这些已失文件，本机只能证算术闭合、不能重数。禁止预估回填。 |

## 冻结值与输入依赖（实测）

- **F23**（V657 FACT_INDEX 第 24 行，行长度 5690 字节）：口径 A 458 / 27.69%，口径 B 291 / 17.59%，宽口径 293 / 17.71%，完全无④ 1,196，分母 1,654；另有 12 / 2 / 9 等派生计数。声明输入 `coverage.tsv`（记载 4,147,334 B / 18,498 行 / 8 列）与 `COVERAGE/PANEL.md` 均不在盘。R14_COMMON L7726 记档 2「可重算」仅指**算术闭合**（458+1196=1654、863+791=1654、458/1654=27.69% 等逐位复现），L7681–7740 记 16/16 缺失路径曾在本树快照内、后被移除。底层计数不可重数。
- **F35**（第 36 行，行长度 7788 字节）：`named_S(R14) >= ceil(0.9n)` 且 `proved >= ceil(0.5n)`；`proved_strict` 定义有一手代码权威（`strict_panel.py:78`），但分母 `n`（atlas 内分母）及判据式原文只在已失的 `COVERAGE/PANEL.md`，本机仅有二手转述 ⇒ R14_COMMON L7732 归为档 3（真不可核验）。
- **86.19%**：R14_COMMON L13976 实测 8 处（statement 3 + limitations 5）= 5 处撤回说明 + 3 处定性说明 + 0 处裸用；F24 行内记 R138 已**撤下该数**，R136 三实现实测 99.992%（1,392,481/1,392,592）有字节对应，仅保留「单列地址、无可回原址复核第二列」的结构判据。原值 86.19% 已撤销且不可由现盘重算，维持冻结、不作预估回填。

## 现态门禁（只读运行）

- 收口期间共跑 3 次：①首次 `rc=0`，C16 测 747 sections（pinned 744），unpinned 2，输出长度 2860 字节，`\bFAIL\b` 文本命中 1（NOTE 中 "can never FAIL"），`unpinned` 文本命中 1。②中间一次因外部并发写入 `R14_COMMON.md`（747→748 sections）短暂出现 `rc=1`，唯一 FAIL 为 `C16 section(s) hollowed out (body below per-section floor): [(760, 1341, 1342)]`（节 760 正文 1341 < 钉值 1342，min margin -1）。③最终收口复跑 `rc=0`，C16 测 748 sections（pinned 745）、hollow/deficient 0、unpinned 2、min margin 0；`\bFAIL\b` 文本命中 1 全部来自 NOTE，无实际 FAIL 行。三次运行关键文件 sha 前后不变（`sha_changed_during_gate=[]`）。
- 相关 NOTE：C19 指针 `R17_R131_FACTINDEX_V657/FACT_INDEX.tsv` sha `54ba09d8` / 571,709 B 三处一致；C20 三路解析一致；C11 col7 `ok=0 fail=0 frozen-unverifiable=12 claims-none=19`；C18 结构性零检验。

## 轮次与后台收口

- 卡面自报轮次：卡面未打印轮次数字（19 行调度卡），申请预算 80 轮。
- 主会话观察：Bash 调用约 12 次（含 1 次超时后台取证 + 2 次进程态查询 + 1 次 ToolSearch + 1 次 TaskStop + 若干单次取证/摘要读取），远低于 80。
- **OVERTIME：否**。
- 后台进程：启动过 1 次 `bvmiyje26`（精确 PID 3926803 / 3926804），已用 TaskStop 精确终止；收口复查 3926803 / 3926804 / 3927916 均 `alive=False`，**无孤儿**。
- 产物：仅 `_r472/cardB_evidence.txt`（证据全文，约 699 KB）与 `_r472/cardB_summary.md`（本摘要）。
