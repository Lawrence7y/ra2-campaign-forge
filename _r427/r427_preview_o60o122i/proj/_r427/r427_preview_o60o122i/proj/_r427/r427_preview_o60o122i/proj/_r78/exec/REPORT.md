# R78-EXEC-1 报告：三族残渣站点在三种粒度上的重叠

执行员：R17 子代理（家族 deepseek，角色 executor）
产物：本文件 + overlap_exec_r78.py（同目录，可复跑，末行打印自测项与 FAIL 数）
数据来源：只读 _r77/c0full_r77.json、_r76/legal_r76.json、_r76/tablebreak_r76.json。
本文件所有数字均为本次运行实测，未引用任何既有报告结论。

## 一、输入与口径

| 族 | 文件 | 取用字段 | 原始行数 | 站点键 |
|---|---|---|---|---|
| C0 | _r77/c0full_r77.json | rows[] | 61 | (file, off) |
| LEGAL | _r76/legal_r76.json | A_sites.TAB + A_sites.FF | 39（TAB 38 + FF 1） | (file, off) |
| TABLE | _r76/tablebreak_r76.json | rows[] | 8 | (file, off)，off 需自行定位 |

粒度定义（逐字固定）：

- 粒度 A 字节偏移：同 file 且同 off 即同一站点。
- 粒度 B 行：同 file 且同行号即同一站点。
- 粒度 C 文件：同 file 即同一站点。

每族在任何交集运算前先按该粒度去重，表内基数即去重后基数。并集为三族去重站点集合的并集大小，不是三基数相加。

### TABLE 站点偏移的定位法（实测采用）

采用「第 line 行末尾那个 0x0A 的字节偏移」，即 nl[line-1]（nl 为文件中全部 0x0A 位置按升序列表）；若该行是末行且无换行，则取文件长度。本次 8 行**全部**走 newline_terminating_line 分支，没有任何一行落到 eof_no_trailing_newline 分支。

逐行实测偏移（脚本每次运行都会打印同样 8 行，可核）：

| 文件 | line | 定位出的 off |
|---|---|---|
| lead/GOAL_THREE_TARGETS_20261018.md | 26212 | 2118037 |
| lead/ROUND_SUBAGENT_LOG_TRIGOAL_20261017.md | 1652 | 178164 |
| lead/ROUND_SUBAGENT_LOG_TRIGOAL_20261017.md | 2543 | 296630 |
| lead/ROUND_SUBAGENT_LOG_TRIGOAL_20261017.md | 2589 | 300075 |
| lead/ROUND_SUBAGENT_LOG_TRIGOAL_20261017.md | 2599 | 300555 |
| lead/next_re_20261117_r14/R14_COMMON.md | 207 | 33429 |
| re_atlas/LEDGER.md | 1252 | 57135 |
| re_atlas/kb/30_ini_subsystem.md | 306 | 18033 |

定位后已双向回验：这 8 个偏移用「offset 落在哪一行」反算，全部返回原 line（自测项 TABLE_derived_off_maps_back_to_its_line），且这 8 个字节全部是 0x0A（自测项 TABLE_every_off_lands_on_0x0A）。

### 与调度卡描述不一致的两处（据实报告）

1. 卡片称「C0 与 LEGAL 有 line 字段」。实测 LEGAL 的 A_sites 行只有 file/off/byte/letter/macro/attest/restore/right，**没有 line 字段**。因此粒度 B 的 LEGAL 行号由我按 off 反算（0x0A 归属它所终结的那一行），不是照抄字段。C0 的 line 字段则与反算结果 61/61 完全一致（自测项 C0_line_field_consistent_with_off），说明两侧行号口径相同。
2. 卡片给出的 TABLE 定位法与「restore 只在行尾」的实际语义一致，无需修正；但要注意 TABLE 站点落在换行符上，而 C0 的生成域显式排除了 0x09/0x0A/0x0D，LEGAL 站点则落在 0x09/(0x0C)。这决定了粒度 A 上 TABLE 与另两族结构性不重叠。

## 二、主表（行=粒度，列=三族基数 / 三个交集 / 并集）

| 粒度 | C0 | LEGAL | TABLE | C0∩LEGAL | C0∩TABLE | LEGAL∩TABLE | 并集 | （对照：三基数直加） |
|---|---|---|---|---|---|---|---|---|
| A 字节偏移（file+off） | 61 | 39 | 8 | 1 | 0 | 0 | **107** | 108 |
| B 行（file+line） | 33 | 8 | 8 | 1 | 1 | 0 | **47** | 49 |
| C 文件（file） | 9 | 3 | 5 | 1 | 2 | 0 | **14** | 17 |

交集成员（脚本打印，便于复核）：

- 粒度 A：C0∩LEGAL = docs/re/re_sprint_S12_report.md @4700（该字节实测值为 0x0C，即 C0 的 FF 站点与 LEGAL 的 FF 站点同一字节）；C0∩TABLE、LEGAL∩TABLE 均空。
- 粒度 B：C0∩LEGAL = docs/re/re_sprint_S12_report.md 行 56；C0∩TABLE = lead/next_re_20261117_r14/R14_COMMON.md 行 207；LEGAL∩TABLE 空。
- 粒度 C：C0∩LEGAL = docs/re/re_sprint_S12_report.md；C0∩TABLE = lead/ROUND_SUBAGENT_LOG_TRIGOAL_20261017.md、lead/next_re_20261117_r14/R14_COMMON.md；LEGAL∩TABLE 空。

## 三、三条控制的实测结果

1. 正控（必须报 1）：合成语料 synthetic_r78.md = 字节 "aa\nbb\ncc\n"（0x0A 在 2、5、8）。令 C0 站点 off=2，TABLE 站点取 line=1 定位得 off=2。交集算子实测 **1**，通过。同站点在粒度 B、C 上实测也各为 1（行/文件粒度算子在同站点时同样报 1）。
2. 负控（必须报 0）：同一合成语料，TABLE 改取 line=2 定位得 off=5，C0 仍 off=2。交集实测 **0**，通过。
3. 自证（LEGAL 的 TAB/FF 合并基数）：TAB 原始 38 条、FF 原始 1 条，按 (file,off) 判重后 TAB|FF 合并基数 = **39**，TAB∩FF = **0**。即 TAB 与 FF 之间**没有**重合站点，合并基数等于两者行数之和（自测项已用 39 = 38 + 1 - 0 恒等式校验）。

自测总计 18 项，FAIL = 0（脚本末行：SELFTEST items=18 FAIL=0 failed=none，退出码 0）。

## 四、结论

三族不能直接相加。

- 粒度 A 下三基数和为 108，去重并集为 107（C0 与 LEGAL 在 FF 站点上重合 1 个）；
- 粒度 B 下 49 -> 47（C0∩LEGAL 1 + C0∩TABLE 1）；
- 粒度 C 下 17 -> 14（重合 1 + 2）。

三种粒度给出的并集依次为 107 / 47 / 14，跨度很大，说明「三族共多少残渣」这个问题在弱粒度上会被同文件/同行的多站点重复计数迅速放大（C0 的 61 个字节站点只分布在 9 个文件、33 行）。因此对外只能报「字节偏移粒度去重后的并集 107」这一最强口径；若按文件口径报 14，会掩盖 C0 内部同文件多站点的实情。LEGAL 与 TABLE 在三种粒度上都不相交，可视为彼此独立的残渣来源。

## 五、可复跑与边界

运行：python3 _r78/exec/overlap_exec_r78.py

只读三个输入 json 与它们所指的文件字节；不写任何既有文件；不读 _r78 下他人产物。未测项：无（本卡要求的 6 个交集数、3 个粒度并集、三族基数、三条控制、TAB/FF 合并基数均已实测）。卡面与产物均未使用反引号。
