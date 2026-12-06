# R77-TSV-1 执行报告：.tsv 列宽断裂计数

角色：R17 子代理（executor，家族 deepseek）。只写本目录两个产物文件，未修改任何既有文件。

## 0. 声明

- 未读取任何既有脚本（包括本轮其它子代理的脚本）；本报告全部数字来自本目录 tsv_exec_r77.py 与本节列明的临时命令行复算。
- 未使用任何既有报告或脚本里的数字。
- 复算手段：除 tsv_exec_r77.py 外，另用一次性 awk 单行表达式（未落盘）独立重算断裂文件与断裂行数，结果一致；用一次性 python 片段统计表头 tab 数、CRLF 文件、同目录兄弟文件第三条列取值来源，相关数字均在下列各节标出。
- 行内代码与路径一律用纯文本或等宽反引号以外的写法，本文件不含反引号。

## 1. 判定口径（本算子唯一定义）

1. 行切分：文件按字节 0x0A 切分；若最后一段是空串（文件以换行结尾），该空串不算一行，不计数。
2. 每行去掉行尾单个 0x0D（兼容 CRLF），再去判定；判定只看 0x09 字节的个数。
3. 表头行 = 第 1 个物理行（1-based 行号 1），其 tab 数记作 H。
4. 数据行 = 行号 >= 2；先剔除空行与纯空白行（仅含空格/制表/回车），剩下的行 tab 数不等于 H 即记 1 处断裂。
5. 空行、纯空白行、末行空串一律不计入断裂，只在控制项 (a) 里报出被排除的数量。
6. 扫描根 = 仓库根 /home/t628/projects/ra2-campaign-forge。跳过：路径含 __pycache__ 的；lead/next_re_20261117_r14/R17_LEAD_BASELINE/ 下的；_r77/ 下的。
7. 文件选择仅按后缀 .tsv（区分大小写的字面后缀）；仓库内不存在大写 .TSV 后缀的文件（find -iname '*.tsv' -not -name '*.tsv' 为空）。

## 2. 扫描规模

| 项 | 数 |
|---|---|
| 扫到的 .tsv 文件数（已按第 6 条跳过） | 39 |
| 被跳过、未计入的 .tsv 文件数（R17_LEAD_BASELINE 下） | 2 |
| 仓库内 .tsv 文件总数（跳过前，find 统计） | 41 |
| 物理行总数（第 1 条口径） | 105164 |
| 含 CRLF 行的文件数（已按第 2 条去 CR 后判定） | 8 |

## 3. 结论数（只报数）

| 项 | 数 |
|---|---|
| 断裂文件数 | 4 |
| 断裂总行数 | 614 |
| 其中断裂行数 = 611 的文件 | 1（lead/dropped611/raw/sets_611.tsv） |
| 其中断裂行数 = 1 的文件 | 3 |

## 4. 逐文件扫描表

| # | 文件 | 字节 | 表头tab数H | 物理行数 | 末行有换行 | 断裂行数 | 排除空行数 |
|---|---|---|---|---|---|---|---|
| 1 | _ghidra/S08-KPROVED2/EVIDENCE/DIRECT_CALLS.tsv | 277 | 3 | 20 | 是 | 0 | 0 |
| 2 | _ghidra/S08-KPROVED2/EVIDENCE/FEATURES.tsv | 1117 | 14 | 20 | 是 | 0 | 0 |
| 3 | _ghidra/S08-KPROVED2/EVIDENCE/S08_RTTI.tsv | 3206 | 10 | 20 | 是 | 0 | 0 |
| 4 | _ghidra/S08-KPROVED2/EVIDENCE/VTABLE_IMM_WRITES.tsv | 161 | 2 | 4 | 是 | 0 | 0 |
| 5 | _ghidra/S08-KPROVED2/EVIDENCE/VT_BROAD.tsv | 293 | 3 | 6 | 是 | 0 | 0 |
| 6 | lead/dropped611/raw/cont01/E20_worklist.tsv | 2686 | 5 | 129 | 是 | 0 | 0 |
| 7 | lead/dropped611/raw/cont01/E22_events.tsv | 255768 | 9 | 3164 | 是 | 0 | 0 |
| 8 | lead/dropped611/raw/cont01/E28_classes.tsv | 3434 | 4 | 129 | 是 | 0 | 0 |
| 9 | lead/dropped611/raw/sets_611.tsv | 12239 | 2 | 612 | 是 | 611 | 0 |
| 10 | lead/dropped611/raw/sets_681.tsv | 22492 | 2 | 682 | 是 | 0 | 0 |
| 11 | lead/dropped611/raw/sets_681_minus_611.tsv | 2329 | 2 | 71 | 是 | 0 | 0 |
| 12 | lead/next_re_20261117_r14/DISC_ESTABLISH.tsv | 3661 | 5 | 29 | 否 | 0 | 0 |
| 13 | lead/next_re_20261117_r14/DISC_NS_MAP.tsv | 2844 | 7 | 11 | 是 | 0 | 0 |
| 14 | lead/next_re_20261117_r14/DISC_RECHECK.tsv | 10028 | 6 | 31 | 是 | 0 | 0 |
| 15 | lead/next_re_20261117_r14/DISC_UNVERIFIABLE.tsv | 2961 | 7 | 13 | 是 | 0 | 0 |
| 16 | lead/next_re_20261117_r14/GATE_BEHAV/CASES.tsv | 1549 | 6 | 9 | 是 | 0 | 0 |
| 17 | lead/next_re_20261117_r14/R17_R101_TIER_FINAL_4417/tier_final_4417.tsv | 696579 | 3 | 4418 | 是 | 0 | 0 |
| 18 | lead/next_re_20261117_r14/R17_R102_FACTINDEX_V530/FACT_INDEX.tsv | 58491 | 4 | 55 | 是 | 0 | 0 |
| 19 | lead/next_re_20261117_r14/R17_R103_FACTINDEX_V531/FACT_INDEX.tsv | 60011 | 4 | 55 | 是 | 0 | 0 |
| 20 | lead/next_re_20261117_r14/R17_R17_SLOT73_MAP/reverse_map.tsv | 1940 | 3 | 43 | 是 | 0 | 0 |
| 21 | lead/next_re_20261117_r14/R17_R19_RTTI_XCHECK/reconcile.tsv | 162621 | 2 | 1209 | 是 | 0 | 0 |
| 22 | lead/next_re_20261117_r14/R17_R24_RECON_FINAL/reconcile_final.tsv | 18915 | 6 | 430 | 是 | 0 | 0 |
| 23 | lead/next_re_20261117_r14/R17_R56_FACTINDEX_V53/lead_byte_checks.tsv | 2203 | 2 | 36 | 是 | 0 | 0 |
| 24 | lead/next_re_20261117_r14/R17_R62_ADEQUACY/lead_recheck.tsv | 3913 | 4 | 20 | 是 | 0 | 0 |
| 25 | lead/next_re_20261117_r14/R17_R64_ADEQUACY2/lead_recheck2.tsv | 1409 | 3 | 5 | 是 | 0 | 0 |
| 26 | lead/next_re_20261117_r14/R17_R72_T1_CLEANSCALE/files_tier_A_snap2.tsv | 2351479 | 4 | 24724 | 是 | 0 | 0 |
| 27 | lead/next_re_20261117_r14/R17_R72_T1_CLEANSCALE/files_tier_C.tsv | 2220862 | 4 | 23348 | 是 | 0 | 0 |
| 28 | lead/next_re_20261117_r14/R17_R78_T1_RECLASS/files_tier_Cprime.tsv | 2527341 | 5 | 18713 | 是 | 0 | 0 |
| 29 | lead/next_re_20261117_r14/R17_R81_T2_EVID/_verdicts.tsv | 112713 | 4 | 1244 | 是 | 1 | 0 |
| 30 | lead/next_re_20261117_r14/R17_R84_T1_NARRATIVE/should_exclude.tsv | 244144 | 3 | 1470 | 是 | 1 | 0 |
| 31 | lead/next_re_20261117_r14/R17_R88_T1_SEMDEF/tier_final.tsv | 661259 | 4 | 4520 | 是 | 1 | 0 |
| 32 | lead/next_re_20261117_r14/R17_R92_T1_REJUDGE/q3_matrix.tsv | 665 | 3 | 20 | 是 | 0 | 0 |
| 33 | lead/next_re_20261117_r14/R17_R92_T1_REJUDGE/rejudge1242.tsv | 390764 | 14 | 1243 | 是 | 0 | 0 |
| 34 | lead/next_re_20261117_r14/R17_R96_TIER_FINAL_4413/tier_final_4413.tsv | 695870 | 3 | 4414 | 是 | 0 | 0 |
| 35 | lead/next_re_20261117_r14/R17_R97_TIER_FINAL_4413B/tier_final_4413b.tsv | 695928 | 3 | 4414 | 是 | 0 | 0 |
| 36 | lead/next_re_20261117_r14/R17_R99_TIER_FINAL_4416/tier_final_4416.tsv | 696393 | 3 | 4417 | 是 | 0 | 0 |
| 37 | lead/next_re_20261117_r14/_r67/unique_content_4417.tsv | 894044 | 6 | 4418 | 是 | 0 | 0 |
| 38 | lead/re_atlas_reassess_20261112/step1_manifest_baseline.tsv | 90500 | 4 | 499 | 是 | 0 | 0 |
| 39 | lead/re_atlas_reassess_20261112/step1_re_atlas_manifest.tsv | 90500 | 4 | 499 | 是 | 0 | 0 |

## 5. 三条控制实测

控制 (a)：空行与末行空串不得计入。

- 全仓库被剔除的空行/纯空白行：0 行。
- 被剔除的末行空串：38 个（38 个文件以 0x0A 结尾，各剔除 1 个末段空串；仅 lead/next_re_20261117_r14/DISC_ESTABLISH.tsv 不以换行结尾，无末段空串）。
- 专项自测：4 行文件中间插 1 个空行 + 1 个纯空格行，算子报 排除 2、断裂 0；无末换行与有末换行的同样内容物理行数都为 2。以上在自测项 blank_excluded==2、blank_file_breaks==0、no_trailing_nl_not_counted、trailing_nl_not_counted 中实测 PASS。

控制 (b)：正控（临时目录合成，4 行：表头 3 列、2 行合法、1 行少一列）。

- 合成内容：a/tab/b/tab/c 换行 1/tab/2/tab/3 换行 4/tab/5/tab/6 换行 7/tab/8 换行。
- 算子实测：H=2，断裂 1 处，行号 4，该行 tab 数 1。自测项 pos_control_break_count==1、pos_control_break_line_no==4、pos_control_break_tabs==1、pos_control_header_tabs==2 全 PASS。
- 即算子在正控上不恒报 0。

控制 (c)：负控（临时目录合成，全合法）。

- 合成内容：4 行，每行 3 列（表头 a/b/c，3 行数据各 3 列）。
- 算子实测：物理行 4，断裂 0 处。自测项 neg_control_break_count==0、neg_control_n_line==4 PASS。

另附判定口径的自测（同一次运行内）：CRLF 双行文件断裂 0（crlf_stripped）；预览转义长度与内容正确（hexpreview_starts_x、hexpreview_len）；跳过规则生效（skip_no_r77、skip_no_baseline、skip_no_pycache、no_dup_rels=39）；第三步列取值命中/不命中分别为 True/False（col3_hit_true、col3_miss_false）。

自测项 19，FAIL 0。

## 6. 逐处定位表（全部 614 处）

前 80 字节原文中，可打印 ASCII 原样写出，其余字节写成反斜杠 x 加两位大写十六进制；0x09 即 tab，写为反斜杠 x09。

| 序 | 文件 | 行号(1-based) | 该行tab数 | 表头H | 前80字节原文 | 第三步 | 命中的兄弟文件 |
|---|---|---|---|---|---|---|---|
| 1 | lead/dropped611/raw/sets_611.tsv | 2 | 9 | 2 | 0\x09X\x090\x090\x094\x090\x096\x098\x09E\x090 | yes | sets_681.tsv |
| 2 | lead/dropped611/raw/sets_611.tsv | 3 | 9 | 2 | 0\x09X\x090\x090\x094\x090\x096\x098\x09E\x090 | yes | sets_681.tsv |
| 3 | lead/dropped611/raw/sets_611.tsv | 4 | 9 | 2 | 0\x09X\x090\x090\x094\x090\x096\x098\x09E\x090 | yes | sets_681.tsv |
| 4 | lead/dropped611/raw/sets_611.tsv | 5 | 9 | 2 | 0\x09X\x090\x090\x094\x090\x096\x098\x09E\x090 | yes | sets_681.tsv |
| 5 | lead/dropped611/raw/sets_611.tsv | 6 | 9 | 2 | 0\x09X\x090\x090\x094\x090\x096\x098\x09E\x090 | yes | sets_681.tsv |
| 6 | lead/dropped611/raw/sets_611.tsv | 7 | 9 | 2 | 0\x09X\x090\x090\x094\x090\x096\x098\x09E\x090 | yes | sets_681.tsv |
| 7 | lead/dropped611/raw/sets_611.tsv | 8 | 9 | 2 | 0\x09X\x090\x090\x094\x090\x096\x098\x09E\x090 | yes | sets_681.tsv |
| 8 | lead/dropped611/raw/sets_611.tsv | 9 | 9 | 2 | 0\x09X\x090\x090\x094\x090\x096\x098\x09E\x090 | yes | sets_681.tsv |
| 9 | lead/dropped611/raw/sets_611.tsv | 10 | 9 | 2 | 0\x09X\x090\x090\x094\x090\x096\x098\x09E\x090 | yes | sets_681.tsv |
| 10 | lead/dropped611/raw/sets_611.tsv | 11 | 9 | 2 | 0\x09X\x090\x090\x094\x090\x096\x098\x09E\x090 | yes | sets_681.tsv |
| 11 | lead/dropped611/raw/sets_611.tsv | 12 | 9 | 2 | 0\x09X\x090\x090\x094\x090\x096\x098\x09E\x090 | yes | sets_681.tsv |
| 12 | lead/dropped611/raw/sets_611.tsv | 13 | 9 | 2 | 0\x09X\x090\x090\x094\x090\x096\x098\x09E\x090 | yes | sets_681.tsv |
| 13 | lead/dropped611/raw/sets_611.tsv | 14 | 9 | 2 | 0\x09X\x090\x090\x094\x090\x096\x098\x09E\x090 | yes | sets_681.tsv |
| 14 | lead/dropped611/raw/sets_611.tsv | 15 | 9 | 2 | 0\x09X\x090\x090\x094\x090\x096\x098\x09E\x090 | yes | sets_681.tsv |
| 15 | lead/dropped611/raw/sets_611.tsv | 16 | 9 | 2 | 0\x09X\x090\x090\x094\x090\x096\x098\x09E\x090 | yes | sets_681.tsv |
| 16 | lead/dropped611/raw/sets_611.tsv | 17 | 9 | 2 | 0\x09X\x090\x090\x094\x090\x096\x098\x09E\x090 | yes | sets_681.tsv |
| 17 | lead/dropped611/raw/sets_611.tsv | 18 | 9 | 2 | 0\x09X\x090\x090\x094\x090\x096\x098\x09F\x090 | yes | sets_681.tsv |
| 18 | lead/dropped611/raw/sets_611.tsv | 19 | 9 | 2 | 0\x09X\x090\x090\x094\x090\x096\x09F\x090\x090 | yes | sets_681.tsv |
| 19 | lead/dropped611/raw/sets_611.tsv | 20 | 9 | 2 | 0\x09X\x090\x090\x094\x091\x090\x092\x092\x090 | yes | sets_681.tsv |
| 20 | lead/dropped611/raw/sets_611.tsv | 21 | 9 | 2 | 0\x09X\x090\x090\x094\x091\x090\x092\x093\x090 | yes | sets_681.tsv |
| 21 | lead/dropped611/raw/sets_611.tsv | 22 | 9 | 2 | 0\x09X\x090\x090\x094\x092\x097\x099\x094\x090 | yes | sets_681.tsv |
| 22 | lead/dropped611/raw/sets_611.tsv | 23 | 9 | 2 | 0\x09X\x090\x090\x094\x092\x097\x099\x094\x090 | yes | sets_681.tsv |
| 23 | lead/dropped611/raw/sets_611.tsv | 24 | 9 | 2 | 0\x09X\x090\x090\x094\x092\x097\x099\x094\x090 | yes | sets_681.tsv |
| 24 | lead/dropped611/raw/sets_611.tsv | 25 | 9 | 2 | 0\x09X\x090\x090\x094\x093\x093\x09E\x09D\x090 | yes | sets_681.tsv |
| 25 | lead/dropped611/raw/sets_611.tsv | 26 | 9 | 2 | 0\x09X\x090\x090\x094\x095\x09E\x099\x097\x090 | yes | sets_681.tsv |
| 26 | lead/dropped611/raw/sets_611.tsv | 27 | 9 | 2 | 0\x09X\x090\x090\x094\x095\x09E\x099\x097\x090 | yes | sets_681.tsv |
| 27 | lead/dropped611/raw/sets_611.tsv | 28 | 9 | 2 | 0\x09X\x090\x090\x094\x095\x09E\x099\x097\x090 | yes | sets_681.tsv |
| 28 | lead/dropped611/raw/sets_611.tsv | 29 | 9 | 2 | 0\x09X\x090\x090\x094\x096\x09B\x090\x095\x090 | yes | sets_681.tsv |
| 29 | lead/dropped611/raw/sets_611.tsv | 30 | 9 | 2 | 0\x09X\x090\x090\x094\x096\x09B\x090\x095\x090 | yes | sets_681.tsv |
| 30 | lead/dropped611/raw/sets_611.tsv | 31 | 9 | 2 | 0\x09X\x090\x090\x094\x096\x09B\x090\x095\x090 | yes | sets_681.tsv |
| 31 | lead/dropped611/raw/sets_611.tsv | 32 | 9 | 2 | 0\x09X\x090\x090\x094\x096\x09B\x090\x095\x090 | yes | sets_681.tsv |
| 32 | lead/dropped611/raw/sets_611.tsv | 33 | 9 | 2 | 0\x09X\x090\x090\x094\x098\x09A\x094\x09F\x090 | yes | sets_681.tsv |
| 33 | lead/dropped611/raw/sets_611.tsv | 34 | 9 | 2 | 0\x09X\x090\x090\x094\x098\x09A\x094\x09F\x090 | yes | sets_681.tsv |
| 34 | lead/dropped611/raw/sets_611.tsv | 35 | 9 | 2 | 0\x09X\x090\x090\x094\x098\x09A\x096\x092\x090 | yes | sets_681.tsv |
| 35 | lead/dropped611/raw/sets_611.tsv | 36 | 9 | 2 | 0\x09X\x090\x090\x094\x098\x09D\x09C\x099\x090 | yes | sets_681.tsv |
| 36 | lead/dropped611/raw/sets_611.tsv | 37 | 9 | 2 | 0\x09X\x090\x090\x094\x098\x09D\x09C\x099\x090 | yes | sets_681.tsv |
| 37 | lead/dropped611/raw/sets_611.tsv | 38 | 9 | 2 | 0\x09X\x090\x090\x094\x098\x09D\x09C\x099\x090 | yes | sets_681.tsv |
| 38 | lead/dropped611/raw/sets_611.tsv | 39 | 9 | 2 | 0\x09X\x090\x090\x094\x098\x09D\x09C\x099\x090 | yes | sets_681.tsv |
| 39 | lead/dropped611/raw/sets_611.tsv | 40 | 9 | 2 | 0\x09X\x090\x090\x094\x09A\x094\x092\x09F\x090 | yes | sets_681.tsv |
| 40 | lead/dropped611/raw/sets_611.tsv | 41 | 9 | 2 | 0\x09X\x090\x090\x094\x09A\x096\x090\x09E\x090 | yes | sets_681.tsv |
| 41 | lead/dropped611/raw/sets_611.tsv | 42 | 9 | 2 | 0\x09X\x090\x090\x094\x09A\x096\x090\x09E\x090 | yes | sets_681.tsv |
| 42 | lead/dropped611/raw/sets_611.tsv | 43 | 9 | 2 | 0\x09X\x090\x090\x094\x09A\x096\x090\x09E\x090 | yes | sets_681.tsv |
| 43 | lead/dropped611/raw/sets_611.tsv | 44 | 9 | 2 | 0\x09X\x090\x090\x094\x09A\x096\x090\x09E\x090 | yes | sets_681.tsv |
| 44 | lead/dropped611/raw/sets_611.tsv | 45 | 9 | 2 | 0\x09X\x090\x090\x094\x09A\x096\x091\x09C\x090 | yes | sets_681.tsv |
| 45 | lead/dropped611/raw/sets_611.tsv | 46 | 9 | 2 | 0\x09X\x090\x090\x094\x09A\x096\x091\x09C\x090 | yes | sets_681.tsv |
| 46 | lead/dropped611/raw/sets_611.tsv | 47 | 9 | 2 | 0\x09X\x090\x090\x094\x09A\x096\x091\x09C\x090 | yes | sets_681.tsv |
| 47 | lead/dropped611/raw/sets_611.tsv | 48 | 9 | 2 | 0\x09X\x090\x090\x094\x09A\x096\x091\x09C\x090 | yes | sets_681.tsv |
| 48 | lead/dropped611/raw/sets_611.tsv | 49 | 9 | 2 | 0\x09X\x090\x090\x094\x09A\x096\x091\x09C\x090 | yes | sets_681.tsv |
| 49 | lead/dropped611/raw/sets_611.tsv | 50 | 9 | 2 | 0\x09X\x090\x090\x094\x09A\x096\x091\x09C\x090 | yes | sets_681.tsv |
| 50 | lead/dropped611/raw/sets_611.tsv | 51 | 9 | 2 | 0\x09X\x090\x090\x094\x09A\x096\x091\x09C\x090 | yes | sets_681.tsv |
| 51 | lead/dropped611/raw/sets_611.tsv | 52 | 9 | 2 | 0\x09X\x090\x090\x094\x09A\x09F\x092\x09A\x090 | yes | sets_681.tsv |
| 52 | lead/dropped611/raw/sets_611.tsv | 53 | 9 | 2 | 0\x09X\x090\x090\x094\x09A\x09F\x092\x09A\x090 | yes | sets_681.tsv |
| 53 | lead/dropped611/raw/sets_611.tsv | 54 | 9 | 2 | 0\x09X\x090\x090\x094\x09B\x096\x09C\x093\x090 | yes | sets_681.tsv |
| 54 | lead/dropped611/raw/sets_611.tsv | 55 | 9 | 2 | 0\x09X\x090\x090\x094\x09B\x09B\x09C\x099\x090 | yes | sets_681.tsv |
| 55 | lead/dropped611/raw/sets_611.tsv | 56 | 9 | 2 | 0\x09X\x090\x090\x094\x09B\x09B\x09C\x099\x090 | yes | sets_681.tsv |
| 56 | lead/dropped611/raw/sets_611.tsv | 57 | 9 | 2 | 0\x09X\x090\x090\x094\x09B\x09B\x09C\x099\x090 | yes | sets_681.tsv |
| 57 | lead/dropped611/raw/sets_611.tsv | 58 | 9 | 2 | 0\x09X\x090\x090\x094\x09C\x09A\x09C\x094\x090 | yes | sets_681.tsv |
| 58 | lead/dropped611/raw/sets_611.tsv | 59 | 9 | 2 | 0\x09X\x090\x090\x094\x09C\x09A\x09C\x094\x090 | yes | sets_681.tsv |
| 59 | lead/dropped611/raw/sets_611.tsv | 60 | 9 | 2 | 0\x09X\x090\x090\x094\x09C\x09A\x09C\x09B\x090 | yes | sets_681.tsv |
| 60 | lead/dropped611/raw/sets_611.tsv | 61 | 9 | 2 | 0\x09X\x090\x090\x094\x09C\x09A\x09C\x09B\x090 | yes | sets_681.tsv |
| 61 | lead/dropped611/raw/sets_611.tsv | 62 | 9 | 2 | 0\x09X\x090\x090\x094\x09C\x09A\x09D\x090\x090 | yes | sets_681.tsv |
| 62 | lead/dropped611/raw/sets_611.tsv | 63 | 9 | 2 | 0\x09X\x090\x090\x094\x09C\x09A\x09D\x095\x090 | yes | sets_681.tsv |
| 63 | lead/dropped611/raw/sets_611.tsv | 64 | 9 | 2 | 0\x09X\x090\x090\x094\x09C\x09A\x09D\x095\x090 | yes | sets_681.tsv |
| 64 | lead/dropped611/raw/sets_611.tsv | 65 | 9 | 2 | 0\x09X\x090\x090\x094\x09F\x099\x09A\x095\x090 | yes | sets_681.tsv |
| 65 | lead/dropped611/raw/sets_611.tsv | 66 | 9 | 2 | 0\x09X\x090\x090\x094\x09F\x099\x09A\x095\x090 | yes | sets_681.tsv |
| 66 | lead/dropped611/raw/sets_611.tsv | 67 | 9 | 2 | 0\x09X\x090\x090\x094\x09F\x099\x09A\x095\x090 | yes | sets_681.tsv |
| 67 | lead/dropped611/raw/sets_611.tsv | 68 | 9 | 2 | 0\x09X\x090\x090\x094\x09F\x099\x09A\x095\x090 | yes | sets_681.tsv |
| 68 | lead/dropped611/raw/sets_611.tsv | 69 | 9 | 2 | 0\x09X\x090\x090\x094\x09F\x099\x09A\x095\x090 | yes | sets_681.tsv |
| 69 | lead/dropped611/raw/sets_611.tsv | 70 | 9 | 2 | 0\x09X\x090\x090\x094\x09F\x099\x09A\x095\x090 | yes | sets_681.tsv |
| 70 | lead/dropped611/raw/sets_611.tsv | 71 | 9 | 2 | 0\x09X\x090\x090\x094\x09F\x099\x09A\x095\x090 | yes | sets_681.tsv |
| 71 | lead/dropped611/raw/sets_611.tsv | 72 | 9 | 2 | 0\x09X\x090\x090\x094\x09F\x099\x09A\x095\x090 | yes | sets_681.tsv |
| 72 | lead/dropped611/raw/sets_611.tsv | 73 | 9 | 2 | 0\x09X\x090\x090\x094\x09F\x099\x09A\x095\x090 | yes | sets_681.tsv |
| 73 | lead/dropped611/raw/sets_611.tsv | 74 | 9 | 2 | 0\x09X\x090\x090\x094\x09F\x099\x09A\x095\x090 | yes | sets_681.tsv |
| 74 | lead/dropped611/raw/sets_611.tsv | 75 | 9 | 2 | 0\x09X\x090\x090\x094\x09F\x099\x09A\x095\x090 | yes | sets_681.tsv |
| 75 | lead/dropped611/raw/sets_611.tsv | 76 | 9 | 2 | 0\x09X\x090\x090\x094\x09F\x099\x09A\x099\x090 | yes | sets_681.tsv |
| 76 | lead/dropped611/raw/sets_611.tsv | 77 | 9 | 2 | 0\x09X\x090\x090\x094\x09F\x099\x09A\x099\x090 | yes | sets_681.tsv |
| 77 | lead/dropped611/raw/sets_611.tsv | 78 | 9 | 2 | 0\x09X\x090\x090\x095\x092\x09C\x09B\x099\x090 | yes | sets_681.tsv |
| 78 | lead/dropped611/raw/sets_611.tsv | 79 | 9 | 2 | 0\x09X\x090\x090\x095\x093\x094\x099\x09C\x090 | yes | sets_681.tsv |
| 79 | lead/dropped611/raw/sets_611.tsv | 80 | 9 | 2 | 0\x09X\x090\x090\x095\x093\x094\x099\x09C\x090 | yes | sets_681.tsv |
| 80 | lead/dropped611/raw/sets_611.tsv | 81 | 9 | 2 | 0\x09X\x090\x090\x095\x093\x094\x09F\x09A\x090 | yes | sets_681.tsv |
| 81 | lead/dropped611/raw/sets_611.tsv | 82 | 9 | 2 | 0\x09X\x090\x090\x095\x093\x099\x09E\x09B\x090 | yes | sets_681.tsv |
| 82 | lead/dropped611/raw/sets_611.tsv | 83 | 9 | 2 | 0\x09X\x090\x090\x095\x093\x099\x09E\x09B\x090 | yes | sets_681.tsv |
| 83 | lead/dropped611/raw/sets_611.tsv | 84 | 9 | 2 | 0\x09X\x090\x090\x095\x093\x099\x09E\x09B\x090 | yes | sets_681.tsv |
| 84 | lead/dropped611/raw/sets_611.tsv | 85 | 9 | 2 | 0\x09X\x090\x090\x095\x093\x09A\x091\x090\x090 | yes | sets_681.tsv |
| 85 | lead/dropped611/raw/sets_611.tsv | 86 | 9 | 2 | 0\x09X\x090\x090\x095\x093\x09A\x091\x091\x090 | yes | sets_681.tsv |
| 86 | lead/dropped611/raw/sets_611.tsv | 87 | 9 | 2 | 0\x09X\x090\x090\x095\x093\x09A\x091\x091\x090 | yes | sets_681.tsv |
| 87 | lead/dropped611/raw/sets_611.tsv | 88 | 9 | 2 | 0\x09X\x090\x090\x095\x093\x09A\x091\x094\x090 | yes | sets_681.tsv |
| 88 | lead/dropped611/raw/sets_611.tsv | 89 | 9 | 2 | 0\x09X\x090\x090\x095\x093\x09B\x090\x098\x090 | yes | sets_681.tsv |
| 89 | lead/dropped611/raw/sets_611.tsv | 90 | 9 | 2 | 0\x09X\x090\x090\x095\x093\x09B\x094\x090\x090 | yes | sets_681.tsv |
| 90 | lead/dropped611/raw/sets_611.tsv | 91 | 9 | 2 | 0\x09X\x090\x090\x095\x093\x09B\x094\x090\x090 | yes | sets_681.tsv |
| 91 | lead/dropped611/raw/sets_611.tsv | 92 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x095\x091\x095\x090 | yes | sets_681.tsv |
| 92 | lead/dropped611/raw/sets_611.tsv | 93 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x095\x091\x095\x090 | yes | sets_681.tsv |
| 93 | lead/dropped611/raw/sets_611.tsv | 94 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x095\x091\x095\x090 | yes | sets_681.tsv |
| 94 | lead/dropped611/raw/sets_611.tsv | 95 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x094\x095\x090 | yes | sets_681.tsv |
| 95 | lead/dropped611/raw/sets_611.tsv | 96 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x094\x095\x090 | yes | sets_681.tsv |
| 96 | lead/dropped611/raw/sets_611.tsv | 97 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x094\x095\x090 | yes | sets_681.tsv |
| 97 | lead/dropped611/raw/sets_611.tsv | 98 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x095\x093\x090 | yes | sets_681.tsv |
| 98 | lead/dropped611/raw/sets_611.tsv | 99 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x095\x093\x090 | yes | sets_681.tsv |
| 99 | lead/dropped611/raw/sets_611.tsv | 100 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x095\x09C\x090 | yes | sets_681.tsv |
| 100 | lead/dropped611/raw/sets_611.tsv | 101 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x095\x09C\x090 | yes | sets_681.tsv |
| 101 | lead/dropped611/raw/sets_611.tsv | 102 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x095\x09C\x090 | yes | sets_681.tsv |
| 102 | lead/dropped611/raw/sets_611.tsv | 103 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x095\x09C\x090 | yes | sets_681.tsv |
| 103 | lead/dropped611/raw/sets_611.tsv | 104 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x095\x09C\x090 | yes | sets_681.tsv |
| 104 | lead/dropped611/raw/sets_611.tsv | 105 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x095\x09C\x090 | yes | sets_681.tsv |
| 105 | lead/dropped611/raw/sets_611.tsv | 106 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x095\x09C\x090 | yes | sets_681.tsv |
| 106 | lead/dropped611/raw/sets_611.tsv | 107 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x095\x09C\x090 | yes | sets_681.tsv |
| 107 | lead/dropped611/raw/sets_611.tsv | 108 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x095\x09C\x090 | yes | sets_681.tsv |
| 108 | lead/dropped611/raw/sets_611.tsv | 109 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x095\x09C\x090 | yes | sets_681.tsv |
| 109 | lead/dropped611/raw/sets_611.tsv | 110 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x095\x09C\x090 | yes | sets_681.tsv |
| 110 | lead/dropped611/raw/sets_611.tsv | 111 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x095\x09C\x090 | yes | sets_681.tsv |
| 111 | lead/dropped611/raw/sets_611.tsv | 112 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x095\x09C\x090 | yes | sets_681.tsv |
| 112 | lead/dropped611/raw/sets_611.tsv | 113 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x095\x09C\x090 | yes | sets_681.tsv |
| 113 | lead/dropped611/raw/sets_611.tsv | 114 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x095\x09C\x090 | yes | sets_681.tsv |
| 114 | lead/dropped611/raw/sets_611.tsv | 115 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x095\x09C\x090 | yes | sets_681.tsv |
| 115 | lead/dropped611/raw/sets_611.tsv | 116 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x095\x09C\x090 | yes | sets_681.tsv |
| 116 | lead/dropped611/raw/sets_611.tsv | 117 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x095\x09C\x090 | yes | sets_681.tsv |
| 117 | lead/dropped611/raw/sets_611.tsv | 118 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x095\x09C\x090 | yes | sets_681.tsv |
| 118 | lead/dropped611/raw/sets_611.tsv | 119 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x095\x09C\x090 | yes | sets_681.tsv |
| 119 | lead/dropped611/raw/sets_611.tsv | 120 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x095\x09C\x090 | yes | sets_681.tsv |
| 120 | lead/dropped611/raw/sets_611.tsv | 121 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x095\x09C\x090 | yes | sets_681.tsv |
| 121 | lead/dropped611/raw/sets_611.tsv | 122 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x095\x09C\x090 | yes | sets_681.tsv |
| 122 | lead/dropped611/raw/sets_611.tsv | 123 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x095\x09C\x090 | yes | sets_681.tsv |
| 123 | lead/dropped611/raw/sets_611.tsv | 124 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x095\x09C\x090 | yes | sets_681.tsv |
| 124 | lead/dropped611/raw/sets_611.tsv | 125 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x095\x09C\x090 | yes | sets_681.tsv |
| 125 | lead/dropped611/raw/sets_611.tsv | 126 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x095\x09C\x090 | yes | sets_681.tsv |
| 126 | lead/dropped611/raw/sets_611.tsv | 127 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x095\x09C\x090 | yes | sets_681.tsv |
| 127 | lead/dropped611/raw/sets_611.tsv | 128 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x095\x09C\x090 | yes | sets_681.tsv |
| 128 | lead/dropped611/raw/sets_611.tsv | 129 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x095\x09C\x090 | yes | sets_681.tsv |
| 129 | lead/dropped611/raw/sets_611.tsv | 130 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x095\x09C\x090 | yes | sets_681.tsv |
| 130 | lead/dropped611/raw/sets_611.tsv | 131 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x095\x09C\x090 | yes | sets_681.tsv |
| 131 | lead/dropped611/raw/sets_611.tsv | 132 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x095\x09C\x090 | yes | sets_681.tsv |
| 132 | lead/dropped611/raw/sets_611.tsv | 133 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x095\x09C\x090 | yes | sets_681.tsv |
| 133 | lead/dropped611/raw/sets_611.tsv | 134 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x095\x09C\x090 | yes | sets_681.tsv |
| 134 | lead/dropped611/raw/sets_611.tsv | 135 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x095\x09C\x090 | yes | sets_681.tsv |
| 135 | lead/dropped611/raw/sets_611.tsv | 136 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x095\x09C\x090 | yes | sets_681.tsv |
| 136 | lead/dropped611/raw/sets_611.tsv | 137 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x095\x09C\x090 | yes | sets_681.tsv |
| 137 | lead/dropped611/raw/sets_611.tsv | 138 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x095\x09C\x090 | yes | sets_681.tsv |
| 138 | lead/dropped611/raw/sets_611.tsv | 139 | 9 | 2 | 0\x09X\x090\x090\x095\x094\x09F\x095\x09C\x090 | yes | sets_681.tsv |
| 139 | lead/dropped611/raw/sets_611.tsv | 140 | 9 | 2 | 0\x09X\x090\x090\x095\x095\x094\x099\x09A\x090 | yes | sets_681.tsv |
| 140 | lead/dropped611/raw/sets_611.tsv | 141 | 9 | 2 | 0\x09X\x090\x090\x095\x095\x09A\x097\x093\x090 | yes | sets_681.tsv |
| 141 | lead/dropped611/raw/sets_611.tsv | 142 | 9 | 2 | 0\x09X\x090\x090\x095\x095\x09A\x09F\x094\x090 | yes | sets_681.tsv |
| 142 | lead/dropped611/raw/sets_611.tsv | 143 | 9 | 2 | 0\x09X\x090\x090\x095\x095\x09A\x09F\x094\x090 | yes | sets_681.tsv |
| 143 | lead/dropped611/raw/sets_611.tsv | 144 | 9 | 2 | 0\x09X\x090\x090\x095\x095\x09A\x09F\x094\x090 | yes | sets_681.tsv |
| 144 | lead/dropped611/raw/sets_611.tsv | 145 | 9 | 2 | 0\x09X\x090\x090\x095\x095\x09A\x09F\x095\x090 | yes | sets_681.tsv |
| 145 | lead/dropped611/raw/sets_611.tsv | 146 | 9 | 2 | 0\x09X\x090\x090\x095\x09A\x09D\x09D\x091\x090 | yes | sets_681.tsv |
| 146 | lead/dropped611/raw/sets_611.tsv | 147 | 9 | 2 | 0\x09X\x090\x090\x095\x09B\x09D\x091\x09F\x090 | yes | sets_681.tsv |
| 147 | lead/dropped611/raw/sets_611.tsv | 148 | 9 | 2 | 0\x09X\x090\x090\x095\x09B\x09F\x092\x096\x090 | yes | sets_681.tsv |
| 148 | lead/dropped611/raw/sets_611.tsv | 149 | 9 | 2 | 0\x09X\x090\x090\x095\x09B\x09F\x092\x096\x090 | yes | sets_681.tsv |
| 149 | lead/dropped611/raw/sets_611.tsv | 150 | 9 | 2 | 0\x09X\x090\x090\x095\x09B\x09F\x092\x096\x090 | yes | sets_681.tsv |
| 150 | lead/dropped611/raw/sets_611.tsv | 151 | 9 | 2 | 0\x09X\x090\x090\x095\x09B\x09F\x092\x096\x090 | yes | sets_681.tsv |
| 151 | lead/dropped611/raw/sets_611.tsv | 152 | 9 | 2 | 0\x09X\x090\x090\x095\x09B\x09F\x092\x096\x090 | yes | sets_681.tsv |
| 152 | lead/dropped611/raw/sets_611.tsv | 153 | 9 | 2 | 0\x09X\x090\x090\x095\x09B\x09F\x094\x095\x090 | yes | sets_681.tsv |
| 153 | lead/dropped611/raw/sets_611.tsv | 154 | 9 | 2 | 0\x09X\x090\x090\x095\x09D\x09F\x094\x091\x090 | yes | sets_681.tsv |
| 154 | lead/dropped611/raw/sets_611.tsv | 155 | 9 | 2 | 0\x09X\x090\x090\x095\x09D\x09F\x094\x091\x090 | yes | sets_681.tsv |
| 155 | lead/dropped611/raw/sets_611.tsv | 156 | 9 | 2 | 0\x09X\x090\x090\x095\x09D\x09F\x098\x09C\x090 | yes | sets_681.tsv |
| 156 | lead/dropped611/raw/sets_611.tsv | 157 | 9 | 2 | 0\x09X\x090\x090\x095\x09D\x09F\x098\x09C\x090 | yes | sets_681.tsv |
| 157 | lead/dropped611/raw/sets_611.tsv | 158 | 9 | 2 | 0\x09X\x090\x090\x095\x09D\x09F\x098\x09C\x090 | yes | sets_681.tsv |
| 158 | lead/dropped611/raw/sets_611.tsv | 159 | 9 | 2 | 0\x09X\x090\x090\x095\x09D\x09F\x098\x09C\x090 | yes | sets_681.tsv |
| 159 | lead/dropped611/raw/sets_611.tsv | 160 | 9 | 2 | 0\x09X\x090\x090\x095\x09D\x09F\x098\x09C\x090 | yes | sets_681.tsv |
| 160 | lead/dropped611/raw/sets_611.tsv | 161 | 9 | 2 | 0\x09X\x090\x090\x095\x09E\x096\x098\x09A\x090 | yes | sets_681.tsv |
| 161 | lead/dropped611/raw/sets_611.tsv | 162 | 9 | 2 | 0\x09X\x090\x090\x095\x09E\x096\x098\x09A\x090 | yes | sets_681.tsv |
| 162 | lead/dropped611/raw/sets_611.tsv | 163 | 9 | 2 | 0\x09X\x090\x090\x095\x09E\x096\x098\x09A\x090 | yes | sets_681.tsv |
| 163 | lead/dropped611/raw/sets_611.tsv | 164 | 9 | 2 | 0\x09X\x090\x090\x095\x09F\x09E\x096\x092\x090 | yes | sets_681.tsv |
| 164 | lead/dropped611/raw/sets_611.tsv | 165 | 9 | 2 | 0\x09X\x090\x090\x095\x09F\x09E\x096\x092\x090 | yes | sets_681.tsv |
| 165 | lead/dropped611/raw/sets_611.tsv | 166 | 9 | 2 | 0\x09X\x090\x090\x095\x09F\x09E\x096\x092\x090 | yes | sets_681.tsv |
| 166 | lead/dropped611/raw/sets_611.tsv | 167 | 9 | 2 | 0\x09X\x090\x090\x096\x092\x091\x090\x094\x090 | yes | sets_681.tsv |
| 167 | lead/dropped611/raw/sets_611.tsv | 168 | 9 | 2 | 0\x09X\x090\x090\x096\x092\x091\x090\x094\x090 | yes | sets_681.tsv |
| 168 | lead/dropped611/raw/sets_611.tsv | 169 | 9 | 2 | 0\x09X\x090\x090\x096\x092\x091\x090\x094\x090 | yes | sets_681.tsv |
| 169 | lead/dropped611/raw/sets_611.tsv | 170 | 9 | 2 | 0\x09X\x090\x090\x096\x092\x093\x098\x098\x090 | yes | sets_681.tsv |
| 170 | lead/dropped611/raw/sets_611.tsv | 171 | 9 | 2 | 0\x09X\x090\x090\x096\x095\x09F\x095\x092\x090 | yes | sets_681.tsv |
| 171 | lead/dropped611/raw/sets_611.tsv | 172 | 9 | 2 | 0\x09X\x090\x090\x096\x095\x09F\x095\x092\x090 | yes | sets_681.tsv |
| 172 | lead/dropped611/raw/sets_611.tsv | 173 | 9 | 2 | 0\x09X\x090\x090\x096\x096\x09D\x093\x09A\x090 | yes | sets_681.tsv |
| 173 | lead/dropped611/raw/sets_611.tsv | 174 | 9 | 2 | 0\x09X\x090\x090\x096\x097\x092\x092\x09F\x090 | yes | sets_681.tsv |
| 174 | lead/dropped611/raw/sets_611.tsv | 175 | 9 | 2 | 0\x09X\x090\x090\x096\x097\x092\x092\x09F\x090 | yes | sets_681.tsv |
| 175 | lead/dropped611/raw/sets_611.tsv | 176 | 9 | 2 | 0\x09X\x090\x090\x096\x097\x092\x092\x09F\x090 | yes | sets_681.tsv |
| 176 | lead/dropped611/raw/sets_611.tsv | 177 | 9 | 2 | 0\x09X\x090\x090\x096\x097\x092\x094\x094\x090 | yes | sets_681.tsv |
| 177 | lead/dropped611/raw/sets_611.tsv | 178 | 9 | 2 | 0\x09X\x090\x090\x096\x097\x092\x096\x096\x090 | yes | sets_681.tsv |
| 178 | lead/dropped611/raw/sets_611.tsv | 179 | 9 | 2 | 0\x09X\x090\x090\x096\x097\x092\x098\x09B\x090 | yes | sets_681.tsv |
| 179 | lead/dropped611/raw/sets_611.tsv | 180 | 9 | 2 | 0\x09X\x090\x090\x096\x097\x094\x095\x095\x090 | yes | sets_681.tsv |
| 180 | lead/dropped611/raw/sets_611.tsv | 181 | 9 | 2 | 0\x09X\x090\x090\x096\x097\x094\x096\x095\x090 | yes | sets_681.tsv |
| 181 | lead/dropped611/raw/sets_611.tsv | 182 | 9 | 2 | 0\x09X\x090\x090\x096\x097\x094\x096\x095\x090 | yes | sets_681.tsv |
| 182 | lead/dropped611/raw/sets_611.tsv | 183 | 9 | 2 | 0\x09X\x090\x090\x096\x098\x094\x092\x094\x090 | yes | sets_681.tsv |
| 183 | lead/dropped611/raw/sets_611.tsv | 184 | 9 | 2 | 0\x09X\x090\x090\x096\x098\x094\x092\x094\x090 | yes | sets_681.tsv |
| 184 | lead/dropped611/raw/sets_611.tsv | 185 | 9 | 2 | 0\x09X\x090\x090\x096\x098\x094\x092\x099\x090 | yes | sets_681.tsv |
| 185 | lead/dropped611/raw/sets_611.tsv | 186 | 9 | 2 | 0\x09X\x090\x090\x096\x098\x099\x098\x098\x090 | yes | sets_681.tsv |
| 186 | lead/dropped611/raw/sets_611.tsv | 187 | 9 | 2 | 0\x09X\x090\x090\x096\x098\x09B\x09C\x09E\x090 | yes | sets_681.tsv |
| 187 | lead/dropped611/raw/sets_611.tsv | 188 | 9 | 2 | 0\x09X\x090\x090\x096\x098\x09B\x09C\x09E\x090 | yes | sets_681.tsv |
| 188 | lead/dropped611/raw/sets_611.tsv | 189 | 9 | 2 | 0\x09X\x090\x090\x096\x098\x09B\x09C\x09E\x090 | yes | sets_681.tsv |
| 189 | lead/dropped611/raw/sets_611.tsv | 190 | 9 | 2 | 0\x09X\x090\x090\x096\x098\x09B\x09C\x09E\x090 | yes | sets_681.tsv |
| 190 | lead/dropped611/raw/sets_611.tsv | 191 | 9 | 2 | 0\x09X\x090\x090\x096\x098\x09B\x09D\x090\x090 | yes | sets_681.tsv |
| 191 | lead/dropped611/raw/sets_611.tsv | 192 | 9 | 2 | 0\x09X\x090\x090\x096\x098\x09B\x09D\x090\x090 | yes | sets_681.tsv |
| 192 | lead/dropped611/raw/sets_611.tsv | 193 | 9 | 2 | 0\x09X\x090\x090\x096\x098\x09B\x09D\x090\x090 | yes | sets_681.tsv |
| 193 | lead/dropped611/raw/sets_611.tsv | 194 | 9 | 2 | 0\x09X\x090\x090\x096\x098\x09B\x09D\x090\x090 | yes | sets_681.tsv |
| 194 | lead/dropped611/raw/sets_611.tsv | 195 | 9 | 2 | 0\x09X\x090\x090\x096\x098\x09B\x09D\x090\x090 | yes | sets_681.tsv |
| 195 | lead/dropped611/raw/sets_611.tsv | 196 | 9 | 2 | 0\x09X\x090\x090\x096\x098\x09B\x09D\x090\x090 | yes | sets_681.tsv |
| 196 | lead/dropped611/raw/sets_611.tsv | 197 | 9 | 2 | 0\x09X\x090\x090\x096\x098\x09B\x09D\x090\x090 | yes | sets_681.tsv |
| 197 | lead/dropped611/raw/sets_611.tsv | 198 | 9 | 2 | 0\x09X\x090\x090\x096\x098\x09B\x09D\x090\x090 | yes | sets_681.tsv |
| 198 | lead/dropped611/raw/sets_611.tsv | 199 | 9 | 2 | 0\x09X\x090\x090\x096\x098\x09B\x09D\x090\x090 | yes | sets_681.tsv |
| 199 | lead/dropped611/raw/sets_611.tsv | 200 | 9 | 2 | 0\x09X\x090\x090\x096\x098\x09B\x09D\x090\x090 | yes | sets_681.tsv |
| 200 | lead/dropped611/raw/sets_611.tsv | 201 | 9 | 2 | 0\x09X\x090\x090\x096\x098\x09B\x09D\x090\x090 | yes | sets_681.tsv |
| 201 | lead/dropped611/raw/sets_611.tsv | 202 | 9 | 2 | 0\x09X\x090\x090\x096\x098\x09B\x09D\x090\x090 | yes | sets_681.tsv |
| 202 | lead/dropped611/raw/sets_611.tsv | 203 | 9 | 2 | 0\x09X\x090\x090\x096\x098\x09B\x09D\x090\x090 | yes | sets_681.tsv |
| 203 | lead/dropped611/raw/sets_611.tsv | 204 | 9 | 2 | 0\x09X\x090\x090\x096\x098\x09B\x09D\x090\x090 | yes | sets_681.tsv |
| 204 | lead/dropped611/raw/sets_611.tsv | 205 | 9 | 2 | 0\x09X\x090\x090\x096\x098\x09B\x09D\x090\x090 | yes | sets_681.tsv |
| 205 | lead/dropped611/raw/sets_611.tsv | 206 | 9 | 2 | 0\x09X\x090\x090\x096\x098\x09B\x09D\x090\x090 | yes | sets_681.tsv |
| 206 | lead/dropped611/raw/sets_611.tsv | 207 | 9 | 2 | 0\x09X\x090\x090\x096\x098\x09B\x09D\x090\x090 | yes | sets_681.tsv |
| 207 | lead/dropped611/raw/sets_611.tsv | 208 | 9 | 2 | 0\x09X\x090\x090\x096\x098\x09B\x09D\x090\x090 | yes | sets_681.tsv |
| 208 | lead/dropped611/raw/sets_611.tsv | 209 | 9 | 2 | 0\x09X\x090\x090\x096\x098\x09C\x090\x095\x090 | yes | sets_681.tsv |
| 209 | lead/dropped611/raw/sets_611.tsv | 210 | 9 | 2 | 0\x09X\x090\x090\x096\x099\x094\x097\x096\x090 | yes | sets_681.tsv |
| 210 | lead/dropped611/raw/sets_611.tsv | 211 | 9 | 2 | 0\x09X\x090\x090\x096\x099\x094\x097\x096\x090 | yes | sets_681.tsv |
| 211 | lead/dropped611/raw/sets_611.tsv | 212 | 9 | 2 | 0\x09X\x090\x090\x096\x099\x094\x097\x096\x090 | yes | sets_681.tsv |
| 212 | lead/dropped611/raw/sets_611.tsv | 213 | 9 | 2 | 0\x09X\x090\x090\x096\x09B\x095\x094\x099\x090 | yes | sets_681.tsv |
| 213 | lead/dropped611/raw/sets_611.tsv | 214 | 9 | 2 | 0\x09X\x090\x090\x096\x09B\x095\x094\x099\x090 | yes | sets_681.tsv |
| 214 | lead/dropped611/raw/sets_611.tsv | 215 | 9 | 2 | 0\x09X\x090\x090\x096\x09B\x095\x094\x099\x090 | yes | sets_681.tsv |
| 215 | lead/dropped611/raw/sets_611.tsv | 216 | 9 | 2 | 0\x09X\x090\x090\x096\x09B\x095\x094\x099\x090 | yes | sets_681.tsv |
| 216 | lead/dropped611/raw/sets_611.tsv | 217 | 9 | 2 | 0\x09X\x090\x090\x096\x09C\x098\x09C\x094\x090 | yes | sets_681.tsv |
| 217 | lead/dropped611/raw/sets_611.tsv | 218 | 9 | 2 | 0\x09X\x090\x090\x096\x09C\x098\x09C\x094\x090 | yes | sets_681.tsv |
| 218 | lead/dropped611/raw/sets_611.tsv | 219 | 9 | 2 | 0\x09X\x090\x090\x096\x09C\x098\x09C\x094\x090 | yes | sets_681.tsv |
| 219 | lead/dropped611/raw/sets_611.tsv | 220 | 9 | 2 | 0\x09X\x090\x090\x096\x09C\x098\x09C\x094\x090 | yes | sets_681.tsv |
| 220 | lead/dropped611/raw/sets_611.tsv | 221 | 9 | 2 | 0\x09X\x090\x090\x096\x09C\x098\x09C\x094\x090 | yes | sets_681.tsv |
| 221 | lead/dropped611/raw/sets_611.tsv | 222 | 9 | 2 | 0\x09X\x090\x090\x096\x09C\x098\x09C\x094\x090 | yes | sets_681.tsv |
| 222 | lead/dropped611/raw/sets_611.tsv | 223 | 9 | 2 | 0\x09X\x090\x090\x096\x09C\x098\x09C\x094\x090 | yes | sets_681.tsv |
| 223 | lead/dropped611/raw/sets_611.tsv | 224 | 9 | 2 | 0\x09X\x090\x090\x096\x09C\x098\x09C\x094\x090 | yes | sets_681.tsv |
| 224 | lead/dropped611/raw/sets_611.tsv | 225 | 9 | 2 | 0\x09X\x090\x090\x096\x09C\x098\x09C\x094\x090 | yes | sets_681.tsv |
| 225 | lead/dropped611/raw/sets_611.tsv | 226 | 9 | 2 | 0\x09X\x090\x090\x096\x09C\x098\x09C\x094\x090 | yes | sets_681.tsv |
| 226 | lead/dropped611/raw/sets_611.tsv | 227 | 9 | 2 | 0\x09X\x090\x090\x096\x09C\x098\x09C\x094\x090 | yes | sets_681.tsv |
| 227 | lead/dropped611/raw/sets_611.tsv | 228 | 9 | 2 | 0\x09X\x090\x090\x096\x09C\x098\x09C\x094\x090 | yes | sets_681.tsv |
| 228 | lead/dropped611/raw/sets_611.tsv | 229 | 9 | 2 | 0\x09X\x090\x090\x096\x09C\x098\x09C\x094\x090 | yes | sets_681.tsv |
| 229 | lead/dropped611/raw/sets_611.tsv | 230 | 9 | 2 | 0\x09X\x090\x090\x096\x09C\x098\x09C\x094\x090 | yes | sets_681.tsv |
| 230 | lead/dropped611/raw/sets_611.tsv | 231 | 9 | 2 | 0\x09X\x090\x090\x096\x09C\x098\x09C\x094\x090 | yes | sets_681.tsv |
| 231 | lead/dropped611/raw/sets_611.tsv | 232 | 9 | 2 | 0\x09X\x090\x090\x096\x09C\x098\x09C\x094\x090 | yes | sets_681.tsv |
| 232 | lead/dropped611/raw/sets_611.tsv | 233 | 9 | 2 | 0\x09X\x090\x090\x096\x09C\x098\x09C\x094\x090 | yes | sets_681.tsv |
| 233 | lead/dropped611/raw/sets_611.tsv | 234 | 9 | 2 | 0\x09X\x090\x090\x096\x09C\x098\x09C\x094\x090 | yes | sets_681.tsv |
| 234 | lead/dropped611/raw/sets_611.tsv | 235 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x091\x09F\x091\x090 | yes | sets_681.tsv |
| 235 | lead/dropped611/raw/sets_611.tsv | 236 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x091\x09F\x091\x090 | yes | sets_681.tsv |
| 236 | lead/dropped611/raw/sets_611.tsv | 237 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x091\x09F\x091\x090 | yes | sets_681.tsv |
| 237 | lead/dropped611/raw/sets_611.tsv | 238 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x091\x09F\x091\x090 | yes | sets_681.tsv |
| 238 | lead/dropped611/raw/sets_611.tsv | 239 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x091\x09F\x091\x090 | yes | sets_681.tsv |
| 239 | lead/dropped611/raw/sets_611.tsv | 240 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x091\x09F\x091\x090 | yes | sets_681.tsv |
| 240 | lead/dropped611/raw/sets_611.tsv | 241 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x091\x09F\x091\x090 | yes | sets_681.tsv |
| 241 | lead/dropped611/raw/sets_611.tsv | 242 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x091\x09F\x091\x090 | yes | sets_681.tsv |
| 242 | lead/dropped611/raw/sets_611.tsv | 243 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x091\x09F\x091\x090 | yes | sets_681.tsv |
| 243 | lead/dropped611/raw/sets_611.tsv | 244 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x091\x09F\x091\x090 | yes | sets_681.tsv |
| 244 | lead/dropped611/raw/sets_611.tsv | 245 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x091\x09F\x09E\x090 | yes | sets_681.tsv |
| 245 | lead/dropped611/raw/sets_611.tsv | 246 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x091\x09F\x09E\x090 | yes | sets_681.tsv |
| 246 | lead/dropped611/raw/sets_611.tsv | 247 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x090\x097\x090 | yes | sets_681.tsv |
| 247 | lead/dropped611/raw/sets_611.tsv | 248 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x090\x097\x090 | yes | sets_681.tsv |
| 248 | lead/dropped611/raw/sets_611.tsv | 249 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x090\x097\x090 | yes | sets_681.tsv |
| 249 | lead/dropped611/raw/sets_611.tsv | 250 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x090\x097\x090 | yes | sets_681.tsv |
| 250 | lead/dropped611/raw/sets_611.tsv | 251 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x090\x097\x090 | yes | sets_681.tsv |
| 251 | lead/dropped611/raw/sets_611.tsv | 252 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x090\x097\x090 | yes | sets_681.tsv |
| 252 | lead/dropped611/raw/sets_611.tsv | 253 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x090\x097\x090 | yes | sets_681.tsv |
| 253 | lead/dropped611/raw/sets_611.tsv | 254 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x090\x097\x090 | yes | sets_681.tsv |
| 254 | lead/dropped611/raw/sets_611.tsv | 255 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x090\x097\x090 | yes | sets_681.tsv |
| 255 | lead/dropped611/raw/sets_611.tsv | 256 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x090\x097\x090 | yes | sets_681.tsv |
| 256 | lead/dropped611/raw/sets_611.tsv | 257 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x090\x097\x090 | yes | sets_681.tsv |
| 257 | lead/dropped611/raw/sets_611.tsv | 258 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x090\x097\x090 | yes | sets_681.tsv |
| 258 | lead/dropped611/raw/sets_611.tsv | 259 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x090\x097\x090 | yes | sets_681.tsv |
| 259 | lead/dropped611/raw/sets_611.tsv | 260 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x090\x097\x090 | yes | sets_681.tsv |
| 260 | lead/dropped611/raw/sets_611.tsv | 261 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x093\x096\x090 | yes | sets_681.tsv |
| 261 | lead/dropped611/raw/sets_611.tsv | 262 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x093\x096\x090 | yes | sets_681.tsv |
| 262 | lead/dropped611/raw/sets_611.tsv | 263 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x093\x096\x090 | yes | sets_681.tsv |
| 263 | lead/dropped611/raw/sets_611.tsv | 264 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x093\x096\x090 | yes | sets_681.tsv |
| 264 | lead/dropped611/raw/sets_611.tsv | 265 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 265 | lead/dropped611/raw/sets_611.tsv | 266 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 266 | lead/dropped611/raw/sets_611.tsv | 267 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 267 | lead/dropped611/raw/sets_611.tsv | 268 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 268 | lead/dropped611/raw/sets_611.tsv | 269 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 269 | lead/dropped611/raw/sets_611.tsv | 270 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 270 | lead/dropped611/raw/sets_611.tsv | 271 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 271 | lead/dropped611/raw/sets_611.tsv | 272 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 272 | lead/dropped611/raw/sets_611.tsv | 273 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 273 | lead/dropped611/raw/sets_611.tsv | 274 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 274 | lead/dropped611/raw/sets_611.tsv | 275 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 275 | lead/dropped611/raw/sets_611.tsv | 276 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 276 | lead/dropped611/raw/sets_611.tsv | 277 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 277 | lead/dropped611/raw/sets_611.tsv | 278 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 278 | lead/dropped611/raw/sets_611.tsv | 279 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 279 | lead/dropped611/raw/sets_611.tsv | 280 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 280 | lead/dropped611/raw/sets_611.tsv | 281 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 281 | lead/dropped611/raw/sets_611.tsv | 282 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 282 | lead/dropped611/raw/sets_611.tsv | 283 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 283 | lead/dropped611/raw/sets_611.tsv | 284 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 284 | lead/dropped611/raw/sets_611.tsv | 285 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 285 | lead/dropped611/raw/sets_611.tsv | 286 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 286 | lead/dropped611/raw/sets_611.tsv | 287 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 287 | lead/dropped611/raw/sets_611.tsv | 288 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 288 | lead/dropped611/raw/sets_611.tsv | 289 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 289 | lead/dropped611/raw/sets_611.tsv | 290 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 290 | lead/dropped611/raw/sets_611.tsv | 291 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 291 | lead/dropped611/raw/sets_611.tsv | 292 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 292 | lead/dropped611/raw/sets_611.tsv | 293 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 293 | lead/dropped611/raw/sets_611.tsv | 294 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 294 | lead/dropped611/raw/sets_611.tsv | 295 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 295 | lead/dropped611/raw/sets_611.tsv | 296 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 296 | lead/dropped611/raw/sets_611.tsv | 297 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 297 | lead/dropped611/raw/sets_611.tsv | 298 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 298 | lead/dropped611/raw/sets_611.tsv | 299 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 299 | lead/dropped611/raw/sets_611.tsv | 300 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 300 | lead/dropped611/raw/sets_611.tsv | 301 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 301 | lead/dropped611/raw/sets_611.tsv | 302 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 302 | lead/dropped611/raw/sets_611.tsv | 303 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 303 | lead/dropped611/raw/sets_611.tsv | 304 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 304 | lead/dropped611/raw/sets_611.tsv | 305 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 305 | lead/dropped611/raw/sets_611.tsv | 306 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 306 | lead/dropped611/raw/sets_611.tsv | 307 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 307 | lead/dropped611/raw/sets_611.tsv | 308 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 308 | lead/dropped611/raw/sets_611.tsv | 309 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 309 | lead/dropped611/raw/sets_611.tsv | 310 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 310 | lead/dropped611/raw/sets_611.tsv | 311 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 311 | lead/dropped611/raw/sets_611.tsv | 312 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 312 | lead/dropped611/raw/sets_611.tsv | 313 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 313 | lead/dropped611/raw/sets_611.tsv | 314 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 314 | lead/dropped611/raw/sets_611.tsv | 315 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 315 | lead/dropped611/raw/sets_611.tsv | 316 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 316 | lead/dropped611/raw/sets_611.tsv | 317 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 317 | lead/dropped611/raw/sets_611.tsv | 318 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 318 | lead/dropped611/raw/sets_611.tsv | 319 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 319 | lead/dropped611/raw/sets_611.tsv | 320 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x092\x097\x099\x090 | yes | sets_681.tsv |
| 320 | lead/dropped611/raw/sets_611.tsv | 321 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x096\x092\x09E\x090 | yes | sets_681.tsv |
| 321 | lead/dropped611/raw/sets_611.tsv | 322 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x096\x092\x09E\x090 | yes | sets_681.tsv |
| 322 | lead/dropped611/raw/sets_611.tsv | 323 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x096\x092\x09E\x090 | yes | sets_681.tsv |
| 323 | lead/dropped611/raw/sets_611.tsv | 324 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x096\x092\x09E\x090 | yes | sets_681.tsv |
| 324 | lead/dropped611/raw/sets_611.tsv | 325 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x096\x092\x09E\x090 | yes | sets_681.tsv |
| 325 | lead/dropped611/raw/sets_611.tsv | 326 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x096\x092\x09E\x090 | yes | sets_681.tsv |
| 326 | lead/dropped611/raw/sets_611.tsv | 327 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x096\x092\x09E\x090 | yes | sets_681.tsv |
| 327 | lead/dropped611/raw/sets_611.tsv | 328 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x096\x092\x09E\x090 | yes | sets_681.tsv |
| 328 | lead/dropped611/raw/sets_611.tsv | 329 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x096\x092\x09E\x090 | yes | sets_681.tsv |
| 329 | lead/dropped611/raw/sets_611.tsv | 330 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x096\x092\x09E\x090 | yes | sets_681.tsv |
| 330 | lead/dropped611/raw/sets_611.tsv | 331 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x096\x092\x09E\x090 | yes | sets_681.tsv |
| 331 | lead/dropped611/raw/sets_611.tsv | 332 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x096\x094\x091\x090 | yes | sets_681.tsv |
| 332 | lead/dropped611/raw/sets_611.tsv | 333 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x096\x094\x091\x090 | yes | sets_681.tsv |
| 333 | lead/dropped611/raw/sets_611.tsv | 334 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x096\x094\x091\x090 | yes | sets_681.tsv |
| 334 | lead/dropped611/raw/sets_611.tsv | 335 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x096\x094\x091\x090 | yes | sets_681.tsv |
| 335 | lead/dropped611/raw/sets_611.tsv | 336 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x096\x094\x091\x090 | yes | sets_681.tsv |
| 336 | lead/dropped611/raw/sets_611.tsv | 337 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x096\x094\x091\x090 | yes | sets_681.tsv |
| 337 | lead/dropped611/raw/sets_611.tsv | 338 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x096\x094\x091\x090 | yes | sets_681.tsv |
| 338 | lead/dropped611/raw/sets_611.tsv | 339 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x096\x09A\x09D\x090 | yes | sets_681.tsv |
| 339 | lead/dropped611/raw/sets_611.tsv | 340 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x096\x09A\x09D\x090 | yes | sets_681.tsv |
| 340 | lead/dropped611/raw/sets_611.tsv | 341 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x096\x09A\x09D\x090 | yes | sets_681.tsv |
| 341 | lead/dropped611/raw/sets_611.tsv | 342 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x096\x09A\x09D\x090 | yes | sets_681.tsv |
| 342 | lead/dropped611/raw/sets_611.tsv | 343 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x098\x097\x090\x090 | yes | sets_681.tsv |
| 343 | lead/dropped611/raw/sets_611.tsv | 344 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x098\x097\x090\x090 | yes | sets_681.tsv |
| 344 | lead/dropped611/raw/sets_611.tsv | 345 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x098\x097\x090\x090 | yes | sets_681.tsv |
| 345 | lead/dropped611/raw/sets_611.tsv | 346 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x098\x097\x090\x090 | yes | sets_681.tsv |
| 346 | lead/dropped611/raw/sets_611.tsv | 347 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x098\x097\x090\x090 | yes | sets_681.tsv |
| 347 | lead/dropped611/raw/sets_611.tsv | 348 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x098\x097\x090\x090 | yes | sets_681.tsv |
| 348 | lead/dropped611/raw/sets_611.tsv | 349 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x098\x097\x090\x090 | yes | sets_681.tsv |
| 349 | lead/dropped611/raw/sets_611.tsv | 350 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x098\x097\x090\x090 | yes | sets_681.tsv |
| 350 | lead/dropped611/raw/sets_611.tsv | 351 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x098\x097\x090\x090 | yes | sets_681.tsv |
| 351 | lead/dropped611/raw/sets_611.tsv | 352 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x098\x097\x090\x090 | yes | sets_681.tsv |
| 352 | lead/dropped611/raw/sets_611.tsv | 353 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x098\x097\x090\x090 | yes | sets_681.tsv |
| 353 | lead/dropped611/raw/sets_611.tsv | 354 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x098\x097\x090\x090 | yes | sets_681.tsv |
| 354 | lead/dropped611/raw/sets_611.tsv | 355 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x098\x097\x090\x090 | yes | sets_681.tsv |
| 355 | lead/dropped611/raw/sets_611.tsv | 356 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x098\x097\x090\x090 | yes | sets_681.tsv |
| 356 | lead/dropped611/raw/sets_611.tsv | 357 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x098\x097\x090\x090 | yes | sets_681.tsv |
| 357 | lead/dropped611/raw/sets_611.tsv | 358 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x098\x097\x090\x090 | yes | sets_681.tsv |
| 358 | lead/dropped611/raw/sets_611.tsv | 359 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x098\x097\x090\x090 | yes | sets_681.tsv |
| 359 | lead/dropped611/raw/sets_611.tsv | 360 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x098\x097\x090\x090 | yes | sets_681.tsv |
| 360 | lead/dropped611/raw/sets_611.tsv | 361 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x098\x097\x090\x090 | yes | sets_681.tsv |
| 361 | lead/dropped611/raw/sets_611.tsv | 362 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x09A\x093\x096\x090 | yes | sets_681.tsv |
| 362 | lead/dropped611/raw/sets_611.tsv | 363 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x09A\x097\x094\x090 | yes | sets_681.tsv |
| 363 | lead/dropped611/raw/sets_611.tsv | 364 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x09A\x097\x094\x090 | yes | sets_681.tsv |
| 364 | lead/dropped611/raw/sets_611.tsv | 365 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x09A\x097\x094\x090 | yes | sets_681.tsv |
| 365 | lead/dropped611/raw/sets_611.tsv | 366 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x09A\x097\x094\x090 | yes | sets_681.tsv |
| 366 | lead/dropped611/raw/sets_611.tsv | 367 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x09A\x097\x094\x090 | yes | sets_681.tsv |
| 367 | lead/dropped611/raw/sets_611.tsv | 368 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x09A\x097\x094\x090 | yes | sets_681.tsv |
| 368 | lead/dropped611/raw/sets_611.tsv | 369 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x09A\x097\x094\x090 | yes | sets_681.tsv |
| 369 | lead/dropped611/raw/sets_611.tsv | 370 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x09A\x097\x094\x090 | yes | sets_681.tsv |
| 370 | lead/dropped611/raw/sets_611.tsv | 371 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x09A\x097\x094\x090 | yes | sets_681.tsv |
| 371 | lead/dropped611/raw/sets_611.tsv | 372 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x09A\x097\x094\x090 | yes | sets_681.tsv |
| 372 | lead/dropped611/raw/sets_611.tsv | 373 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x09A\x097\x094\x090 | yes | sets_681.tsv |
| 373 | lead/dropped611/raw/sets_611.tsv | 374 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x09A\x097\x097\x090 | yes | sets_681.tsv |
| 374 | lead/dropped611/raw/sets_611.tsv | 375 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x09A\x097\x097\x090 | yes | sets_681.tsv |
| 375 | lead/dropped611/raw/sets_611.tsv | 376 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x09C\x094\x093\x090 | yes | sets_681.tsv |
| 376 | lead/dropped611/raw/sets_611.tsv | 377 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x09C\x094\x093\x090 | yes | sets_681.tsv |
| 377 | lead/dropped611/raw/sets_611.tsv | 378 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x09C\x094\x093\x090 | yes | sets_681.tsv |
| 378 | lead/dropped611/raw/sets_611.tsv | 379 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x09C\x094\x093\x090 | yes | sets_681.tsv |
| 379 | lead/dropped611/raw/sets_611.tsv | 380 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x09C\x094\x093\x090 | yes | sets_681.tsv |
| 380 | lead/dropped611/raw/sets_611.tsv | 381 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x09C\x094\x093\x090 | yes | sets_681.tsv |
| 381 | lead/dropped611/raw/sets_611.tsv | 382 | 9 | 2 | 0\x09X\x090\x090\x096\x09D\x09C\x094\x093\x090 | yes | sets_681.tsv |
| 382 | lead/dropped611/raw/sets_611.tsv | 383 | 9 | 2 | 0\x09X\x090\x090\x096\x09E\x09C\x092\x095\x090 | yes | sets_681.tsv |
| 383 | lead/dropped611/raw/sets_611.tsv | 384 | 9 | 2 | 0\x09X\x090\x090\x097\x090\x09D\x091\x095\x090 | yes | sets_681.tsv |
| 384 | lead/dropped611/raw/sets_611.tsv | 385 | 9 | 2 | 0\x09X\x090\x090\x097\x091\x09D\x09C\x09A\x090 | yes | sets_681.tsv |
| 385 | lead/dropped611/raw/sets_611.tsv | 386 | 9 | 2 | 0\x09X\x090\x090\x097\x091\x09D\x09C\x09A\x090 | yes | sets_681.tsv |
| 386 | lead/dropped611/raw/sets_611.tsv | 387 | 9 | 2 | 0\x09X\x090\x090\x097\x091\x09D\x09C\x09A\x090 | yes | sets_681.tsv |
| 387 | lead/dropped611/raw/sets_611.tsv | 388 | 9 | 2 | 0\x09X\x090\x090\x097\x091\x09D\x09C\x09A\x090 | yes | sets_681.tsv |
| 388 | lead/dropped611/raw/sets_611.tsv | 389 | 9 | 2 | 0\x09X\x090\x090\x097\x092\x09B\x093\x099\x090 | yes | sets_681.tsv |
| 389 | lead/dropped611/raw/sets_611.tsv | 390 | 9 | 2 | 0\x09X\x090\x090\x097\x092\x09D\x093\x090\x090 | yes | sets_681.tsv |
| 390 | lead/dropped611/raw/sets_611.tsv | 391 | 9 | 2 | 0\x09X\x090\x090\x097\x092\x09D\x093\x090\x090 | yes | sets_681.tsv |
| 391 | lead/dropped611/raw/sets_611.tsv | 392 | 9 | 2 | 0\x09X\x090\x090\x097\x092\x09D\x093\x090\x090 | yes | sets_681.tsv |
| 392 | lead/dropped611/raw/sets_611.tsv | 393 | 9 | 2 | 0\x09X\x090\x090\x097\x092\x09D\x097\x093\x090 | yes | sets_681.tsv |
| 393 | lead/dropped611/raw/sets_611.tsv | 394 | 9 | 2 | 0\x09X\x090\x090\x097\x092\x09E\x099\x09F\x090 | yes | sets_681.tsv |
| 394 | lead/dropped611/raw/sets_611.tsv | 395 | 9 | 2 | 0\x09X\x090\x090\x097\x092\x09E\x099\x09F\x090 | yes | sets_681.tsv |
| 395 | lead/dropped611/raw/sets_611.tsv | 396 | 9 | 2 | 0\x09X\x090\x090\x097\x092\x09E\x09A\x09D\x090 | yes | sets_681.tsv |
| 396 | lead/dropped611/raw/sets_611.tsv | 397 | 9 | 2 | 0\x09X\x090\x090\x097\x092\x09E\x09A\x09D\x090 | yes | sets_681.tsv |
| 397 | lead/dropped611/raw/sets_611.tsv | 398 | 9 | 2 | 0\x09X\x090\x090\x097\x093\x091\x098\x094\x090 | yes | sets_681.tsv |
| 398 | lead/dropped611/raw/sets_611.tsv | 399 | 9 | 2 | 0\x09X\x090\x090\x097\x093\x094\x092\x091\x090 | yes | sets_681.tsv |
| 399 | lead/dropped611/raw/sets_611.tsv | 400 | 9 | 2 | 0\x09X\x090\x090\x097\x093\x094\x09E\x096\x090 | yes | sets_681.tsv |
| 400 | lead/dropped611/raw/sets_611.tsv | 401 | 9 | 2 | 0\x09X\x090\x090\x097\x093\x094\x09E\x096\x090 | yes | sets_681.tsv |
| 401 | lead/dropped611/raw/sets_611.tsv | 402 | 9 | 2 | 0\x09X\x090\x090\x097\x093\x094\x09E\x096\x090 | yes | sets_681.tsv |
| 402 | lead/dropped611/raw/sets_611.tsv | 403 | 9 | 2 | 0\x09X\x090\x090\x097\x094\x09D\x094\x095\x090 | yes | sets_681.tsv |
| 403 | lead/dropped611/raw/sets_611.tsv | 404 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 404 | lead/dropped611/raw/sets_611.tsv | 405 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 405 | lead/dropped611/raw/sets_611.tsv | 406 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 406 | lead/dropped611/raw/sets_611.tsv | 407 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 407 | lead/dropped611/raw/sets_611.tsv | 408 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 408 | lead/dropped611/raw/sets_611.tsv | 409 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 409 | lead/dropped611/raw/sets_611.tsv | 410 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 410 | lead/dropped611/raw/sets_611.tsv | 411 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 411 | lead/dropped611/raw/sets_611.tsv | 412 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 412 | lead/dropped611/raw/sets_611.tsv | 413 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 413 | lead/dropped611/raw/sets_611.tsv | 414 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 414 | lead/dropped611/raw/sets_611.tsv | 415 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 415 | lead/dropped611/raw/sets_611.tsv | 416 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 416 | lead/dropped611/raw/sets_611.tsv | 417 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 417 | lead/dropped611/raw/sets_611.tsv | 418 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 418 | lead/dropped611/raw/sets_611.tsv | 419 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 419 | lead/dropped611/raw/sets_611.tsv | 420 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 420 | lead/dropped611/raw/sets_611.tsv | 421 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 421 | lead/dropped611/raw/sets_611.tsv | 422 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 422 | lead/dropped611/raw/sets_611.tsv | 423 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 423 | lead/dropped611/raw/sets_611.tsv | 424 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 424 | lead/dropped611/raw/sets_611.tsv | 425 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 425 | lead/dropped611/raw/sets_611.tsv | 426 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 426 | lead/dropped611/raw/sets_611.tsv | 427 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 427 | lead/dropped611/raw/sets_611.tsv | 428 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 428 | lead/dropped611/raw/sets_611.tsv | 429 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 429 | lead/dropped611/raw/sets_611.tsv | 430 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 430 | lead/dropped611/raw/sets_611.tsv | 431 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 431 | lead/dropped611/raw/sets_611.tsv | 432 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 432 | lead/dropped611/raw/sets_611.tsv | 433 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 433 | lead/dropped611/raw/sets_611.tsv | 434 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 434 | lead/dropped611/raw/sets_611.tsv | 435 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 435 | lead/dropped611/raw/sets_611.tsv | 436 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 436 | lead/dropped611/raw/sets_611.tsv | 437 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 437 | lead/dropped611/raw/sets_611.tsv | 438 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 438 | lead/dropped611/raw/sets_611.tsv | 439 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 439 | lead/dropped611/raw/sets_611.tsv | 440 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 440 | lead/dropped611/raw/sets_611.tsv | 441 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 441 | lead/dropped611/raw/sets_611.tsv | 442 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 442 | lead/dropped611/raw/sets_611.tsv | 443 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 443 | lead/dropped611/raw/sets_611.tsv | 444 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 444 | lead/dropped611/raw/sets_611.tsv | 445 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 445 | lead/dropped611/raw/sets_611.tsv | 446 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 446 | lead/dropped611/raw/sets_611.tsv | 447 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 447 | lead/dropped611/raw/sets_611.tsv | 448 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 448 | lead/dropped611/raw/sets_611.tsv | 449 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 449 | lead/dropped611/raw/sets_611.tsv | 450 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 450 | lead/dropped611/raw/sets_611.tsv | 451 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 451 | lead/dropped611/raw/sets_611.tsv | 452 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 452 | lead/dropped611/raw/sets_611.tsv | 453 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 453 | lead/dropped611/raw/sets_611.tsv | 454 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 454 | lead/dropped611/raw/sets_611.tsv | 455 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 455 | lead/dropped611/raw/sets_611.tsv | 456 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 456 | lead/dropped611/raw/sets_611.tsv | 457 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 457 | lead/dropped611/raw/sets_611.tsv | 458 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 458 | lead/dropped611/raw/sets_611.tsv | 459 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 459 | lead/dropped611/raw/sets_611.tsv | 460 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 460 | lead/dropped611/raw/sets_611.tsv | 461 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 461 | lead/dropped611/raw/sets_611.tsv | 462 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 462 | lead/dropped611/raw/sets_611.tsv | 463 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 463 | lead/dropped611/raw/sets_611.tsv | 464 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 464 | lead/dropped611/raw/sets_611.tsv | 465 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 465 | lead/dropped611/raw/sets_611.tsv | 466 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 466 | lead/dropped611/raw/sets_611.tsv | 467 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 467 | lead/dropped611/raw/sets_611.tsv | 468 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 468 | lead/dropped611/raw/sets_611.tsv | 469 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 469 | lead/dropped611/raw/sets_611.tsv | 470 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 470 | lead/dropped611/raw/sets_611.tsv | 471 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 471 | lead/dropped611/raw/sets_611.tsv | 472 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 472 | lead/dropped611/raw/sets_611.tsv | 473 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 473 | lead/dropped611/raw/sets_611.tsv | 474 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 474 | lead/dropped611/raw/sets_611.tsv | 475 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 475 | lead/dropped611/raw/sets_611.tsv | 476 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 476 | lead/dropped611/raw/sets_611.tsv | 477 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 477 | lead/dropped611/raw/sets_611.tsv | 478 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 478 | lead/dropped611/raw/sets_611.tsv | 479 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 479 | lead/dropped611/raw/sets_611.tsv | 480 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 480 | lead/dropped611/raw/sets_611.tsv | 481 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 481 | lead/dropped611/raw/sets_611.tsv | 482 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 482 | lead/dropped611/raw/sets_611.tsv | 483 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 483 | lead/dropped611/raw/sets_611.tsv | 484 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 484 | lead/dropped611/raw/sets_611.tsv | 485 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 485 | lead/dropped611/raw/sets_611.tsv | 486 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 486 | lead/dropped611/raw/sets_611.tsv | 487 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 487 | lead/dropped611/raw/sets_611.tsv | 488 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 488 | lead/dropped611/raw/sets_611.tsv | 489 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 489 | lead/dropped611/raw/sets_611.tsv | 490 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 490 | lead/dropped611/raw/sets_611.tsv | 491 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 491 | lead/dropped611/raw/sets_611.tsv | 492 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 492 | lead/dropped611/raw/sets_611.tsv | 493 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 493 | lead/dropped611/raw/sets_611.tsv | 494 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 494 | lead/dropped611/raw/sets_611.tsv | 495 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 495 | lead/dropped611/raw/sets_611.tsv | 496 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 496 | lead/dropped611/raw/sets_611.tsv | 497 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 497 | lead/dropped611/raw/sets_611.tsv | 498 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x099\x092\x090 | yes | sets_681.tsv |
| 498 | lead/dropped611/raw/sets_611.tsv | 499 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x09E\x092\x090 | yes | sets_681.tsv |
| 499 | lead/dropped611/raw/sets_611.tsv | 500 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x09E\x092\x090 | yes | sets_681.tsv |
| 500 | lead/dropped611/raw/sets_611.tsv | 501 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x09E\x092\x090 | yes | sets_681.tsv |
| 501 | lead/dropped611/raw/sets_611.tsv | 502 | 9 | 2 | 0\x09X\x090\x090\x097\x095\x090\x09E\x092\x090 | yes | sets_681.tsv |
| 502 | lead/dropped611/raw/sets_611.tsv | 503 | 9 | 2 | 0\x09X\x090\x090\x097\x09B\x091\x09D\x09E\x090 | yes | sets_681.tsv |
| 503 | lead/dropped611/raw/sets_611.tsv | 504 | 9 | 2 | 0\x09X\x090\x090\x097\x09B\x091\x09D\x09E\x090 | yes | sets_681.tsv |
| 504 | lead/dropped611/raw/sets_611.tsv | 505 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 505 | lead/dropped611/raw/sets_611.tsv | 506 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 506 | lead/dropped611/raw/sets_611.tsv | 507 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 507 | lead/dropped611/raw/sets_611.tsv | 508 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 508 | lead/dropped611/raw/sets_611.tsv | 509 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 509 | lead/dropped611/raw/sets_611.tsv | 510 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 510 | lead/dropped611/raw/sets_611.tsv | 511 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 511 | lead/dropped611/raw/sets_611.tsv | 512 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 512 | lead/dropped611/raw/sets_611.tsv | 513 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 513 | lead/dropped611/raw/sets_611.tsv | 514 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 514 | lead/dropped611/raw/sets_611.tsv | 515 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 515 | lead/dropped611/raw/sets_611.tsv | 516 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 516 | lead/dropped611/raw/sets_611.tsv | 517 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 517 | lead/dropped611/raw/sets_611.tsv | 518 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 518 | lead/dropped611/raw/sets_611.tsv | 519 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 519 | lead/dropped611/raw/sets_611.tsv | 520 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 520 | lead/dropped611/raw/sets_611.tsv | 521 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 521 | lead/dropped611/raw/sets_611.tsv | 522 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 522 | lead/dropped611/raw/sets_611.tsv | 523 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 523 | lead/dropped611/raw/sets_611.tsv | 524 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 524 | lead/dropped611/raw/sets_611.tsv | 525 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 525 | lead/dropped611/raw/sets_611.tsv | 526 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 526 | lead/dropped611/raw/sets_611.tsv | 527 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 527 | lead/dropped611/raw/sets_611.tsv | 528 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 528 | lead/dropped611/raw/sets_611.tsv | 529 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 529 | lead/dropped611/raw/sets_611.tsv | 530 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 530 | lead/dropped611/raw/sets_611.tsv | 531 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 531 | lead/dropped611/raw/sets_611.tsv | 532 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 532 | lead/dropped611/raw/sets_611.tsv | 533 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 533 | lead/dropped611/raw/sets_611.tsv | 534 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 534 | lead/dropped611/raw/sets_611.tsv | 535 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 535 | lead/dropped611/raw/sets_611.tsv | 536 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 536 | lead/dropped611/raw/sets_611.tsv | 537 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 537 | lead/dropped611/raw/sets_611.tsv | 538 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 538 | lead/dropped611/raw/sets_611.tsv | 539 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 539 | lead/dropped611/raw/sets_611.tsv | 540 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 540 | lead/dropped611/raw/sets_611.tsv | 541 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 541 | lead/dropped611/raw/sets_611.tsv | 542 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 542 | lead/dropped611/raw/sets_611.tsv | 543 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 543 | lead/dropped611/raw/sets_611.tsv | 544 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 544 | lead/dropped611/raw/sets_611.tsv | 545 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 545 | lead/dropped611/raw/sets_611.tsv | 546 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 546 | lead/dropped611/raw/sets_611.tsv | 547 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 547 | lead/dropped611/raw/sets_611.tsv | 548 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 548 | lead/dropped611/raw/sets_611.tsv | 549 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 549 | lead/dropped611/raw/sets_611.tsv | 550 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 550 | lead/dropped611/raw/sets_611.tsv | 551 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 551 | lead/dropped611/raw/sets_611.tsv | 552 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 552 | lead/dropped611/raw/sets_611.tsv | 553 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 553 | lead/dropped611/raw/sets_611.tsv | 554 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 554 | lead/dropped611/raw/sets_611.tsv | 555 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 555 | lead/dropped611/raw/sets_611.tsv | 556 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 556 | lead/dropped611/raw/sets_611.tsv | 557 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 557 | lead/dropped611/raw/sets_611.tsv | 558 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 558 | lead/dropped611/raw/sets_611.tsv | 559 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 559 | lead/dropped611/raw/sets_611.tsv | 560 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 560 | lead/dropped611/raw/sets_611.tsv | 561 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x095\x09F\x090\x090 | yes | sets_681.tsv |
| 561 | lead/dropped611/raw/sets_611.tsv | 562 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x098\x099\x09B\x09C | yes | sets_681.tsv |
| 562 | lead/dropped611/raw/sets_611.tsv | 563 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x098\x099\x09B\x09C | yes | sets_681.tsv |
| 563 | lead/dropped611/raw/sets_611.tsv | 564 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x098\x099\x09B\x09C | yes | sets_681.tsv |
| 564 | lead/dropped611/raw/sets_611.tsv | 565 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x098\x09A\x092\x092 | yes | sets_681.tsv |
| 565 | lead/dropped611/raw/sets_611.tsv | 566 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x098\x09B\x093\x09D | yes | sets_681.tsv |
| 566 | lead/dropped611/raw/sets_611.tsv | 567 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x098\x09E\x091\x097 | yes | sets_681.tsv |
| 567 | lead/dropped611/raw/sets_611.tsv | 568 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x098\x09E\x091\x097 | yes | sets_681.tsv |
| 568 | lead/dropped611/raw/sets_611.tsv | 569 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x098\x09E\x091\x097 | yes | sets_681.tsv |
| 569 | lead/dropped611/raw/sets_611.tsv | 570 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x098\x09E\x091\x097 | yes | sets_681.tsv |
| 570 | lead/dropped611/raw/sets_611.tsv | 571 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x098\x09E\x091\x097 | yes | sets_681.tsv |
| 571 | lead/dropped611/raw/sets_611.tsv | 572 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x098\x09E\x091\x097 | yes | sets_681.tsv |
| 572 | lead/dropped611/raw/sets_611.tsv | 573 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x098\x09E\x091\x097 | yes | sets_681.tsv |
| 573 | lead/dropped611/raw/sets_611.tsv | 574 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x098\x09E\x091\x097 | yes | sets_681.tsv |
| 574 | lead/dropped611/raw/sets_611.tsv | 575 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x098\x09E\x091\x097 | yes | sets_681.tsv |
| 575 | lead/dropped611/raw/sets_611.tsv | 576 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x098\x09E\x091\x097 | yes | sets_681.tsv |
| 576 | lead/dropped611/raw/sets_611.tsv | 577 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x098\x09E\x091\x097 | yes | sets_681.tsv |
| 577 | lead/dropped611/raw/sets_611.tsv | 578 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x098\x09E\x091\x097 | yes | sets_681.tsv |
| 578 | lead/dropped611/raw/sets_611.tsv | 579 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x098\x09E\x091\x097 | yes | sets_681.tsv |
| 579 | lead/dropped611/raw/sets_611.tsv | 580 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x098\x09E\x091\x097 | yes | sets_681.tsv |
| 580 | lead/dropped611/raw/sets_611.tsv | 581 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x098\x09E\x091\x097 | yes | sets_681.tsv |
| 581 | lead/dropped611/raw/sets_611.tsv | 582 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x098\x09E\x091\x097 | yes | sets_681.tsv |
| 582 | lead/dropped611/raw/sets_611.tsv | 583 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x098\x09E\x091\x097 | yes | sets_681.tsv |
| 583 | lead/dropped611/raw/sets_611.tsv | 584 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x098\x09E\x091\x097 | yes | sets_681.tsv |
| 584 | lead/dropped611/raw/sets_611.tsv | 585 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x098\x09E\x091\x097 | yes | sets_681.tsv |
| 585 | lead/dropped611/raw/sets_611.tsv | 586 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x098\x09E\x091\x097 | yes | sets_681.tsv |
| 586 | lead/dropped611/raw/sets_611.tsv | 587 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x098\x09E\x091\x097 | yes | sets_681.tsv |
| 587 | lead/dropped611/raw/sets_611.tsv | 588 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x098\x09E\x091\x097 | yes | sets_681.tsv |
| 588 | lead/dropped611/raw/sets_611.tsv | 589 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x098\x09E\x091\x097 | yes | sets_681.tsv |
| 589 | lead/dropped611/raw/sets_611.tsv | 590 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x098\x09E\x091\x097 | yes | sets_681.tsv |
| 590 | lead/dropped611/raw/sets_611.tsv | 591 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x098\x09E\x091\x097 | yes | sets_681.tsv |
| 591 | lead/dropped611/raw/sets_611.tsv | 592 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x098\x09E\x09F\x094 | yes | sets_681.tsv |
| 592 | lead/dropped611/raw/sets_611.tsv | 593 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x098\x09E\x09F\x094 | yes | sets_681.tsv |
| 593 | lead/dropped611/raw/sets_611.tsv | 594 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x099\x091\x09D\x090 | yes | sets_681.tsv |
| 594 | lead/dropped611/raw/sets_611.tsv | 595 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x099\x091\x09D\x090 | yes | sets_681.tsv |
| 595 | lead/dropped611/raw/sets_611.tsv | 596 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x099\x091\x09D\x090 | yes | sets_681.tsv |
| 596 | lead/dropped611/raw/sets_611.tsv | 597 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x099\x09F\x09F\x090 | yes | sets_681.tsv |
| 597 | lead/dropped611/raw/sets_611.tsv | 598 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x09A\x094\x090\x095 | yes | sets_681.tsv |
| 598 | lead/dropped611/raw/sets_611.tsv | 599 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x09A\x094\x092\x092 | yes | sets_681.tsv |
| 599 | lead/dropped611/raw/sets_611.tsv | 600 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x09A\x094\x092\x092 | yes | sets_681.tsv |
| 600 | lead/dropped611/raw/sets_611.tsv | 601 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x09A\x094\x098\x099 | yes | sets_681.tsv |
| 601 | lead/dropped611/raw/sets_611.tsv | 602 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x09A\x094\x098\x099 | yes | sets_681.tsv |
| 602 | lead/dropped611/raw/sets_611.tsv | 603 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x09A\x094\x098\x099 | yes | sets_681.tsv |
| 603 | lead/dropped611/raw/sets_611.tsv | 604 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x09A\x095\x096\x094 | yes | sets_681.tsv |
| 604 | lead/dropped611/raw/sets_611.tsv | 605 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x09A\x095\x096\x094 | yes | sets_681.tsv |
| 605 | lead/dropped611/raw/sets_611.tsv | 606 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x09A\x095\x096\x094 | yes | sets_681.tsv |
| 606 | lead/dropped611/raw/sets_611.tsv | 607 | 9 | 2 | 0\x09X\x090\x090\x097\x09C\x09A\x097\x09D\x098 | yes | sets_681.tsv |
| 607 | lead/dropped611/raw/sets_611.tsv | 608 | 9 | 2 | 0\x09X\x090\x090\x097\x09D\x09C\x097\x092\x090 | yes | sets_681.tsv |
| 608 | lead/dropped611/raw/sets_611.tsv | 609 | 9 | 2 | 0\x09X\x090\x090\x097\x09D\x09C\x097\x092\x090 | yes | sets_681.tsv |
| 609 | lead/dropped611/raw/sets_611.tsv | 610 | 9 | 2 | 0\x09X\x090\x090\x097\x09D\x09C\x097\x092\x090 | yes | sets_681.tsv |
| 610 | lead/dropped611/raw/sets_611.tsv | 611 | 9 | 2 | 0\x09X\x090\x090\x097\x09D\x09C\x09F\x09C\x094 | yes | sets_681.tsv |
| 611 | lead/dropped611/raw/sets_611.tsv | 612 | 9 | 2 | 0\x09X\x09E\x098\x09D\x093\x09E\x099\x098\x09A | yes | sets_681.tsv |
| 612 | lead/next_re_20261117_r14/R17_R81_T2_EVID/_verdicts.tsv | 1244 | 0 | 4 | DISC_RECHECK discipline=27 round=R55 at=2026-11-22T17:39:19+08:00 anchors=sha256 | no | - |
| 613 | lead/next_re_20261117_r14/R17_R84_T1_NARRATIVE/should_exclude.tsv | 1470 | 0 | 3 | DISC_RECHECK discipline=22 round=R55 at=2026-11-22T17:39:19+08:00 anchors=sha256 | no | - |
| 614 | lead/next_re_20261117_r14/R17_R88_T1_SEMDEF/tier_final.tsv | 4520 | 0 | 4 | DISC_RECHECK discipline=28 round=R55 at=2026-11-22T17:39:19+08:00 anchors=sha256 | no | - |

## 7. 第三步布尔量（逐项）

口径：断裂行去掉全部 tab 后得字符串 S；在同目录「其它文件」（不限于 .tsv）的每一行取第 3 列（tab 切分、index 2、去行尾 CR），存在完全等于 S 的列值即 yes，否则 no。查找是逐目录枚举，不做跨目录搜索。

| 序 | 文件 | 行号 | 去tab后长度(字节) | 第三步 | 命中兄弟文件 |
|---|---|---|---|---|---|
| 1 | lead/dropped611/raw/sets_611.tsv | 2 | 10 | yes | sets_681.tsv |
| 2 | lead/dropped611/raw/sets_611.tsv | 3 | 10 | yes | sets_681.tsv |
| 3 | lead/dropped611/raw/sets_611.tsv | 4 | 10 | yes | sets_681.tsv |
| 4 | lead/dropped611/raw/sets_611.tsv | 5 | 10 | yes | sets_681.tsv |
| 5 | lead/dropped611/raw/sets_611.tsv | 6 | 10 | yes | sets_681.tsv |
| 6 | lead/dropped611/raw/sets_611.tsv | 7 | 10 | yes | sets_681.tsv |
| 7 | lead/dropped611/raw/sets_611.tsv | 8 | 10 | yes | sets_681.tsv |
| 8 | lead/dropped611/raw/sets_611.tsv | 9 | 10 | yes | sets_681.tsv |
| 9 | lead/dropped611/raw/sets_611.tsv | 10 | 10 | yes | sets_681.tsv |
| 10 | lead/dropped611/raw/sets_611.tsv | 11 | 10 | yes | sets_681.tsv |
| 11 | lead/dropped611/raw/sets_611.tsv | 12 | 10 | yes | sets_681.tsv |
| 12 | lead/dropped611/raw/sets_611.tsv | 13 | 10 | yes | sets_681.tsv |
| 13 | lead/dropped611/raw/sets_611.tsv | 14 | 10 | yes | sets_681.tsv |
| 14 | lead/dropped611/raw/sets_611.tsv | 15 | 10 | yes | sets_681.tsv |
| 15 | lead/dropped611/raw/sets_611.tsv | 16 | 10 | yes | sets_681.tsv |
| 16 | lead/dropped611/raw/sets_611.tsv | 17 | 10 | yes | sets_681.tsv |
| 17 | lead/dropped611/raw/sets_611.tsv | 18 | 10 | yes | sets_681.tsv |
| 18 | lead/dropped611/raw/sets_611.tsv | 19 | 10 | yes | sets_681.tsv |
| 19 | lead/dropped611/raw/sets_611.tsv | 20 | 10 | yes | sets_681.tsv |
| 20 | lead/dropped611/raw/sets_611.tsv | 21 | 10 | yes | sets_681.tsv |
| 21 | lead/dropped611/raw/sets_611.tsv | 22 | 10 | yes | sets_681.tsv |
| 22 | lead/dropped611/raw/sets_611.tsv | 23 | 10 | yes | sets_681.tsv |
| 23 | lead/dropped611/raw/sets_611.tsv | 24 | 10 | yes | sets_681.tsv |
| 24 | lead/dropped611/raw/sets_611.tsv | 25 | 10 | yes | sets_681.tsv |
| 25 | lead/dropped611/raw/sets_611.tsv | 26 | 10 | yes | sets_681.tsv |
| 26 | lead/dropped611/raw/sets_611.tsv | 27 | 10 | yes | sets_681.tsv |
| 27 | lead/dropped611/raw/sets_611.tsv | 28 | 10 | yes | sets_681.tsv |
| 28 | lead/dropped611/raw/sets_611.tsv | 29 | 10 | yes | sets_681.tsv |
| 29 | lead/dropped611/raw/sets_611.tsv | 30 | 10 | yes | sets_681.tsv |
| 30 | lead/dropped611/raw/sets_611.tsv | 31 | 10 | yes | sets_681.tsv |
| 31 | lead/dropped611/raw/sets_611.tsv | 32 | 10 | yes | sets_681.tsv |
| 32 | lead/dropped611/raw/sets_611.tsv | 33 | 10 | yes | sets_681.tsv |
| 33 | lead/dropped611/raw/sets_611.tsv | 34 | 10 | yes | sets_681.tsv |
| 34 | lead/dropped611/raw/sets_611.tsv | 35 | 10 | yes | sets_681.tsv |
| 35 | lead/dropped611/raw/sets_611.tsv | 36 | 10 | yes | sets_681.tsv |
| 36 | lead/dropped611/raw/sets_611.tsv | 37 | 10 | yes | sets_681.tsv |
| 37 | lead/dropped611/raw/sets_611.tsv | 38 | 10 | yes | sets_681.tsv |
| 38 | lead/dropped611/raw/sets_611.tsv | 39 | 10 | yes | sets_681.tsv |
| 39 | lead/dropped611/raw/sets_611.tsv | 40 | 10 | yes | sets_681.tsv |
| 40 | lead/dropped611/raw/sets_611.tsv | 41 | 10 | yes | sets_681.tsv |
| 41 | lead/dropped611/raw/sets_611.tsv | 42 | 10 | yes | sets_681.tsv |
| 42 | lead/dropped611/raw/sets_611.tsv | 43 | 10 | yes | sets_681.tsv |
| 43 | lead/dropped611/raw/sets_611.tsv | 44 | 10 | yes | sets_681.tsv |
| 44 | lead/dropped611/raw/sets_611.tsv | 45 | 10 | yes | sets_681.tsv |
| 45 | lead/dropped611/raw/sets_611.tsv | 46 | 10 | yes | sets_681.tsv |
| 46 | lead/dropped611/raw/sets_611.tsv | 47 | 10 | yes | sets_681.tsv |
| 47 | lead/dropped611/raw/sets_611.tsv | 48 | 10 | yes | sets_681.tsv |
| 48 | lead/dropped611/raw/sets_611.tsv | 49 | 10 | yes | sets_681.tsv |
| 49 | lead/dropped611/raw/sets_611.tsv | 50 | 10 | yes | sets_681.tsv |
| 50 | lead/dropped611/raw/sets_611.tsv | 51 | 10 | yes | sets_681.tsv |
| 51 | lead/dropped611/raw/sets_611.tsv | 52 | 10 | yes | sets_681.tsv |
| 52 | lead/dropped611/raw/sets_611.tsv | 53 | 10 | yes | sets_681.tsv |
| 53 | lead/dropped611/raw/sets_611.tsv | 54 | 10 | yes | sets_681.tsv |
| 54 | lead/dropped611/raw/sets_611.tsv | 55 | 10 | yes | sets_681.tsv |
| 55 | lead/dropped611/raw/sets_611.tsv | 56 | 10 | yes | sets_681.tsv |
| 56 | lead/dropped611/raw/sets_611.tsv | 57 | 10 | yes | sets_681.tsv |
| 57 | lead/dropped611/raw/sets_611.tsv | 58 | 10 | yes | sets_681.tsv |
| 58 | lead/dropped611/raw/sets_611.tsv | 59 | 10 | yes | sets_681.tsv |
| 59 | lead/dropped611/raw/sets_611.tsv | 60 | 10 | yes | sets_681.tsv |
| 60 | lead/dropped611/raw/sets_611.tsv | 61 | 10 | yes | sets_681.tsv |
| 61 | lead/dropped611/raw/sets_611.tsv | 62 | 10 | yes | sets_681.tsv |
| 62 | lead/dropped611/raw/sets_611.tsv | 63 | 10 | yes | sets_681.tsv |
| 63 | lead/dropped611/raw/sets_611.tsv | 64 | 10 | yes | sets_681.tsv |
| 64 | lead/dropped611/raw/sets_611.tsv | 65 | 10 | yes | sets_681.tsv |
| 65 | lead/dropped611/raw/sets_611.tsv | 66 | 10 | yes | sets_681.tsv |
| 66 | lead/dropped611/raw/sets_611.tsv | 67 | 10 | yes | sets_681.tsv |
| 67 | lead/dropped611/raw/sets_611.tsv | 68 | 10 | yes | sets_681.tsv |
| 68 | lead/dropped611/raw/sets_611.tsv | 69 | 10 | yes | sets_681.tsv |
| 69 | lead/dropped611/raw/sets_611.tsv | 70 | 10 | yes | sets_681.tsv |
| 70 | lead/dropped611/raw/sets_611.tsv | 71 | 10 | yes | sets_681.tsv |
| 71 | lead/dropped611/raw/sets_611.tsv | 72 | 10 | yes | sets_681.tsv |
| 72 | lead/dropped611/raw/sets_611.tsv | 73 | 10 | yes | sets_681.tsv |
| 73 | lead/dropped611/raw/sets_611.tsv | 74 | 10 | yes | sets_681.tsv |
| 74 | lead/dropped611/raw/sets_611.tsv | 75 | 10 | yes | sets_681.tsv |
| 75 | lead/dropped611/raw/sets_611.tsv | 76 | 10 | yes | sets_681.tsv |
| 76 | lead/dropped611/raw/sets_611.tsv | 77 | 10 | yes | sets_681.tsv |
| 77 | lead/dropped611/raw/sets_611.tsv | 78 | 10 | yes | sets_681.tsv |
| 78 | lead/dropped611/raw/sets_611.tsv | 79 | 10 | yes | sets_681.tsv |
| 79 | lead/dropped611/raw/sets_611.tsv | 80 | 10 | yes | sets_681.tsv |
| 80 | lead/dropped611/raw/sets_611.tsv | 81 | 10 | yes | sets_681.tsv |
| 81 | lead/dropped611/raw/sets_611.tsv | 82 | 10 | yes | sets_681.tsv |
| 82 | lead/dropped611/raw/sets_611.tsv | 83 | 10 | yes | sets_681.tsv |
| 83 | lead/dropped611/raw/sets_611.tsv | 84 | 10 | yes | sets_681.tsv |
| 84 | lead/dropped611/raw/sets_611.tsv | 85 | 10 | yes | sets_681.tsv |
| 85 | lead/dropped611/raw/sets_611.tsv | 86 | 10 | yes | sets_681.tsv |
| 86 | lead/dropped611/raw/sets_611.tsv | 87 | 10 | yes | sets_681.tsv |
| 87 | lead/dropped611/raw/sets_611.tsv | 88 | 10 | yes | sets_681.tsv |
| 88 | lead/dropped611/raw/sets_611.tsv | 89 | 10 | yes | sets_681.tsv |
| 89 | lead/dropped611/raw/sets_611.tsv | 90 | 10 | yes | sets_681.tsv |
| 90 | lead/dropped611/raw/sets_611.tsv | 91 | 10 | yes | sets_681.tsv |
| 91 | lead/dropped611/raw/sets_611.tsv | 92 | 10 | yes | sets_681.tsv |
| 92 | lead/dropped611/raw/sets_611.tsv | 93 | 10 | yes | sets_681.tsv |
| 93 | lead/dropped611/raw/sets_611.tsv | 94 | 10 | yes | sets_681.tsv |
| 94 | lead/dropped611/raw/sets_611.tsv | 95 | 10 | yes | sets_681.tsv |
| 95 | lead/dropped611/raw/sets_611.tsv | 96 | 10 | yes | sets_681.tsv |
| 96 | lead/dropped611/raw/sets_611.tsv | 97 | 10 | yes | sets_681.tsv |
| 97 | lead/dropped611/raw/sets_611.tsv | 98 | 10 | yes | sets_681.tsv |
| 98 | lead/dropped611/raw/sets_611.tsv | 99 | 10 | yes | sets_681.tsv |
| 99 | lead/dropped611/raw/sets_611.tsv | 100 | 10 | yes | sets_681.tsv |
| 100 | lead/dropped611/raw/sets_611.tsv | 101 | 10 | yes | sets_681.tsv |
| 101 | lead/dropped611/raw/sets_611.tsv | 102 | 10 | yes | sets_681.tsv |
| 102 | lead/dropped611/raw/sets_611.tsv | 103 | 10 | yes | sets_681.tsv |
| 103 | lead/dropped611/raw/sets_611.tsv | 104 | 10 | yes | sets_681.tsv |
| 104 | lead/dropped611/raw/sets_611.tsv | 105 | 10 | yes | sets_681.tsv |
| 105 | lead/dropped611/raw/sets_611.tsv | 106 | 10 | yes | sets_681.tsv |
| 106 | lead/dropped611/raw/sets_611.tsv | 107 | 10 | yes | sets_681.tsv |
| 107 | lead/dropped611/raw/sets_611.tsv | 108 | 10 | yes | sets_681.tsv |
| 108 | lead/dropped611/raw/sets_611.tsv | 109 | 10 | yes | sets_681.tsv |
| 109 | lead/dropped611/raw/sets_611.tsv | 110 | 10 | yes | sets_681.tsv |
| 110 | lead/dropped611/raw/sets_611.tsv | 111 | 10 | yes | sets_681.tsv |
| 111 | lead/dropped611/raw/sets_611.tsv | 112 | 10 | yes | sets_681.tsv |
| 112 | lead/dropped611/raw/sets_611.tsv | 113 | 10 | yes | sets_681.tsv |
| 113 | lead/dropped611/raw/sets_611.tsv | 114 | 10 | yes | sets_681.tsv |
| 114 | lead/dropped611/raw/sets_611.tsv | 115 | 10 | yes | sets_681.tsv |
| 115 | lead/dropped611/raw/sets_611.tsv | 116 | 10 | yes | sets_681.tsv |
| 116 | lead/dropped611/raw/sets_611.tsv | 117 | 10 | yes | sets_681.tsv |
| 117 | lead/dropped611/raw/sets_611.tsv | 118 | 10 | yes | sets_681.tsv |
| 118 | lead/dropped611/raw/sets_611.tsv | 119 | 10 | yes | sets_681.tsv |
| 119 | lead/dropped611/raw/sets_611.tsv | 120 | 10 | yes | sets_681.tsv |
| 120 | lead/dropped611/raw/sets_611.tsv | 121 | 10 | yes | sets_681.tsv |
| 121 | lead/dropped611/raw/sets_611.tsv | 122 | 10 | yes | sets_681.tsv |
| 122 | lead/dropped611/raw/sets_611.tsv | 123 | 10 | yes | sets_681.tsv |
| 123 | lead/dropped611/raw/sets_611.tsv | 124 | 10 | yes | sets_681.tsv |
| 124 | lead/dropped611/raw/sets_611.tsv | 125 | 10 | yes | sets_681.tsv |
| 125 | lead/dropped611/raw/sets_611.tsv | 126 | 10 | yes | sets_681.tsv |
| 126 | lead/dropped611/raw/sets_611.tsv | 127 | 10 | yes | sets_681.tsv |
| 127 | lead/dropped611/raw/sets_611.tsv | 128 | 10 | yes | sets_681.tsv |
| 128 | lead/dropped611/raw/sets_611.tsv | 129 | 10 | yes | sets_681.tsv |
| 129 | lead/dropped611/raw/sets_611.tsv | 130 | 10 | yes | sets_681.tsv |
| 130 | lead/dropped611/raw/sets_611.tsv | 131 | 10 | yes | sets_681.tsv |
| 131 | lead/dropped611/raw/sets_611.tsv | 132 | 10 | yes | sets_681.tsv |
| 132 | lead/dropped611/raw/sets_611.tsv | 133 | 10 | yes | sets_681.tsv |
| 133 | lead/dropped611/raw/sets_611.tsv | 134 | 10 | yes | sets_681.tsv |
| 134 | lead/dropped611/raw/sets_611.tsv | 135 | 10 | yes | sets_681.tsv |
| 135 | lead/dropped611/raw/sets_611.tsv | 136 | 10 | yes | sets_681.tsv |
| 136 | lead/dropped611/raw/sets_611.tsv | 137 | 10 | yes | sets_681.tsv |
| 137 | lead/dropped611/raw/sets_611.tsv | 138 | 10 | yes | sets_681.tsv |
| 138 | lead/dropped611/raw/sets_611.tsv | 139 | 10 | yes | sets_681.tsv |
| 139 | lead/dropped611/raw/sets_611.tsv | 140 | 10 | yes | sets_681.tsv |
| 140 | lead/dropped611/raw/sets_611.tsv | 141 | 10 | yes | sets_681.tsv |
| 141 | lead/dropped611/raw/sets_611.tsv | 142 | 10 | yes | sets_681.tsv |
| 142 | lead/dropped611/raw/sets_611.tsv | 143 | 10 | yes | sets_681.tsv |
| 143 | lead/dropped611/raw/sets_611.tsv | 144 | 10 | yes | sets_681.tsv |
| 144 | lead/dropped611/raw/sets_611.tsv | 145 | 10 | yes | sets_681.tsv |
| 145 | lead/dropped611/raw/sets_611.tsv | 146 | 10 | yes | sets_681.tsv |
| 146 | lead/dropped611/raw/sets_611.tsv | 147 | 10 | yes | sets_681.tsv |
| 147 | lead/dropped611/raw/sets_611.tsv | 148 | 10 | yes | sets_681.tsv |
| 148 | lead/dropped611/raw/sets_611.tsv | 149 | 10 | yes | sets_681.tsv |
| 149 | lead/dropped611/raw/sets_611.tsv | 150 | 10 | yes | sets_681.tsv |
| 150 | lead/dropped611/raw/sets_611.tsv | 151 | 10 | yes | sets_681.tsv |
| 151 | lead/dropped611/raw/sets_611.tsv | 152 | 10 | yes | sets_681.tsv |
| 152 | lead/dropped611/raw/sets_611.tsv | 153 | 10 | yes | sets_681.tsv |
| 153 | lead/dropped611/raw/sets_611.tsv | 154 | 10 | yes | sets_681.tsv |
| 154 | lead/dropped611/raw/sets_611.tsv | 155 | 10 | yes | sets_681.tsv |
| 155 | lead/dropped611/raw/sets_611.tsv | 156 | 10 | yes | sets_681.tsv |
| 156 | lead/dropped611/raw/sets_611.tsv | 157 | 10 | yes | sets_681.tsv |
| 157 | lead/dropped611/raw/sets_611.tsv | 158 | 10 | yes | sets_681.tsv |
| 158 | lead/dropped611/raw/sets_611.tsv | 159 | 10 | yes | sets_681.tsv |
| 159 | lead/dropped611/raw/sets_611.tsv | 160 | 10 | yes | sets_681.tsv |
| 160 | lead/dropped611/raw/sets_611.tsv | 161 | 10 | yes | sets_681.tsv |
| 161 | lead/dropped611/raw/sets_611.tsv | 162 | 10 | yes | sets_681.tsv |
| 162 | lead/dropped611/raw/sets_611.tsv | 163 | 10 | yes | sets_681.tsv |
| 163 | lead/dropped611/raw/sets_611.tsv | 164 | 10 | yes | sets_681.tsv |
| 164 | lead/dropped611/raw/sets_611.tsv | 165 | 10 | yes | sets_681.tsv |
| 165 | lead/dropped611/raw/sets_611.tsv | 166 | 10 | yes | sets_681.tsv |
| 166 | lead/dropped611/raw/sets_611.tsv | 167 | 10 | yes | sets_681.tsv |
| 167 | lead/dropped611/raw/sets_611.tsv | 168 | 10 | yes | sets_681.tsv |
| 168 | lead/dropped611/raw/sets_611.tsv | 169 | 10 | yes | sets_681.tsv |
| 169 | lead/dropped611/raw/sets_611.tsv | 170 | 10 | yes | sets_681.tsv |
| 170 | lead/dropped611/raw/sets_611.tsv | 171 | 10 | yes | sets_681.tsv |
| 171 | lead/dropped611/raw/sets_611.tsv | 172 | 10 | yes | sets_681.tsv |
| 172 | lead/dropped611/raw/sets_611.tsv | 173 | 10 | yes | sets_681.tsv |
| 173 | lead/dropped611/raw/sets_611.tsv | 174 | 10 | yes | sets_681.tsv |
| 174 | lead/dropped611/raw/sets_611.tsv | 175 | 10 | yes | sets_681.tsv |
| 175 | lead/dropped611/raw/sets_611.tsv | 176 | 10 | yes | sets_681.tsv |
| 176 | lead/dropped611/raw/sets_611.tsv | 177 | 10 | yes | sets_681.tsv |
| 177 | lead/dropped611/raw/sets_611.tsv | 178 | 10 | yes | sets_681.tsv |
| 178 | lead/dropped611/raw/sets_611.tsv | 179 | 10 | yes | sets_681.tsv |
| 179 | lead/dropped611/raw/sets_611.tsv | 180 | 10 | yes | sets_681.tsv |
| 180 | lead/dropped611/raw/sets_611.tsv | 181 | 10 | yes | sets_681.tsv |
| 181 | lead/dropped611/raw/sets_611.tsv | 182 | 10 | yes | sets_681.tsv |
| 182 | lead/dropped611/raw/sets_611.tsv | 183 | 10 | yes | sets_681.tsv |
| 183 | lead/dropped611/raw/sets_611.tsv | 184 | 10 | yes | sets_681.tsv |
| 184 | lead/dropped611/raw/sets_611.tsv | 185 | 10 | yes | sets_681.tsv |
| 185 | lead/dropped611/raw/sets_611.tsv | 186 | 10 | yes | sets_681.tsv |
| 186 | lead/dropped611/raw/sets_611.tsv | 187 | 10 | yes | sets_681.tsv |
| 187 | lead/dropped611/raw/sets_611.tsv | 188 | 10 | yes | sets_681.tsv |
| 188 | lead/dropped611/raw/sets_611.tsv | 189 | 10 | yes | sets_681.tsv |
| 189 | lead/dropped611/raw/sets_611.tsv | 190 | 10 | yes | sets_681.tsv |
| 190 | lead/dropped611/raw/sets_611.tsv | 191 | 10 | yes | sets_681.tsv |
| 191 | lead/dropped611/raw/sets_611.tsv | 192 | 10 | yes | sets_681.tsv |
| 192 | lead/dropped611/raw/sets_611.tsv | 193 | 10 | yes | sets_681.tsv |
| 193 | lead/dropped611/raw/sets_611.tsv | 194 | 10 | yes | sets_681.tsv |
| 194 | lead/dropped611/raw/sets_611.tsv | 195 | 10 | yes | sets_681.tsv |
| 195 | lead/dropped611/raw/sets_611.tsv | 196 | 10 | yes | sets_681.tsv |
| 196 | lead/dropped611/raw/sets_611.tsv | 197 | 10 | yes | sets_681.tsv |
| 197 | lead/dropped611/raw/sets_611.tsv | 198 | 10 | yes | sets_681.tsv |
| 198 | lead/dropped611/raw/sets_611.tsv | 199 | 10 | yes | sets_681.tsv |
| 199 | lead/dropped611/raw/sets_611.tsv | 200 | 10 | yes | sets_681.tsv |
| 200 | lead/dropped611/raw/sets_611.tsv | 201 | 10 | yes | sets_681.tsv |
| 201 | lead/dropped611/raw/sets_611.tsv | 202 | 10 | yes | sets_681.tsv |
| 202 | lead/dropped611/raw/sets_611.tsv | 203 | 10 | yes | sets_681.tsv |
| 203 | lead/dropped611/raw/sets_611.tsv | 204 | 10 | yes | sets_681.tsv |
| 204 | lead/dropped611/raw/sets_611.tsv | 205 | 10 | yes | sets_681.tsv |
| 205 | lead/dropped611/raw/sets_611.tsv | 206 | 10 | yes | sets_681.tsv |
| 206 | lead/dropped611/raw/sets_611.tsv | 207 | 10 | yes | sets_681.tsv |
| 207 | lead/dropped611/raw/sets_611.tsv | 208 | 10 | yes | sets_681.tsv |
| 208 | lead/dropped611/raw/sets_611.tsv | 209 | 10 | yes | sets_681.tsv |
| 209 | lead/dropped611/raw/sets_611.tsv | 210 | 10 | yes | sets_681.tsv |
| 210 | lead/dropped611/raw/sets_611.tsv | 211 | 10 | yes | sets_681.tsv |
| 211 | lead/dropped611/raw/sets_611.tsv | 212 | 10 | yes | sets_681.tsv |
| 212 | lead/dropped611/raw/sets_611.tsv | 213 | 10 | yes | sets_681.tsv |
| 213 | lead/dropped611/raw/sets_611.tsv | 214 | 10 | yes | sets_681.tsv |
| 214 | lead/dropped611/raw/sets_611.tsv | 215 | 10 | yes | sets_681.tsv |
| 215 | lead/dropped611/raw/sets_611.tsv | 216 | 10 | yes | sets_681.tsv |
| 216 | lead/dropped611/raw/sets_611.tsv | 217 | 10 | yes | sets_681.tsv |
| 217 | lead/dropped611/raw/sets_611.tsv | 218 | 10 | yes | sets_681.tsv |
| 218 | lead/dropped611/raw/sets_611.tsv | 219 | 10 | yes | sets_681.tsv |
| 219 | lead/dropped611/raw/sets_611.tsv | 220 | 10 | yes | sets_681.tsv |
| 220 | lead/dropped611/raw/sets_611.tsv | 221 | 10 | yes | sets_681.tsv |
| 221 | lead/dropped611/raw/sets_611.tsv | 222 | 10 | yes | sets_681.tsv |
| 222 | lead/dropped611/raw/sets_611.tsv | 223 | 10 | yes | sets_681.tsv |
| 223 | lead/dropped611/raw/sets_611.tsv | 224 | 10 | yes | sets_681.tsv |
| 224 | lead/dropped611/raw/sets_611.tsv | 225 | 10 | yes | sets_681.tsv |
| 225 | lead/dropped611/raw/sets_611.tsv | 226 | 10 | yes | sets_681.tsv |
| 226 | lead/dropped611/raw/sets_611.tsv | 227 | 10 | yes | sets_681.tsv |
| 227 | lead/dropped611/raw/sets_611.tsv | 228 | 10 | yes | sets_681.tsv |
| 228 | lead/dropped611/raw/sets_611.tsv | 229 | 10 | yes | sets_681.tsv |
| 229 | lead/dropped611/raw/sets_611.tsv | 230 | 10 | yes | sets_681.tsv |
| 230 | lead/dropped611/raw/sets_611.tsv | 231 | 10 | yes | sets_681.tsv |
| 231 | lead/dropped611/raw/sets_611.tsv | 232 | 10 | yes | sets_681.tsv |
| 232 | lead/dropped611/raw/sets_611.tsv | 233 | 10 | yes | sets_681.tsv |
| 233 | lead/dropped611/raw/sets_611.tsv | 234 | 10 | yes | sets_681.tsv |
| 234 | lead/dropped611/raw/sets_611.tsv | 235 | 10 | yes | sets_681.tsv |
| 235 | lead/dropped611/raw/sets_611.tsv | 236 | 10 | yes | sets_681.tsv |
| 236 | lead/dropped611/raw/sets_611.tsv | 237 | 10 | yes | sets_681.tsv |
| 237 | lead/dropped611/raw/sets_611.tsv | 238 | 10 | yes | sets_681.tsv |
| 238 | lead/dropped611/raw/sets_611.tsv | 239 | 10 | yes | sets_681.tsv |
| 239 | lead/dropped611/raw/sets_611.tsv | 240 | 10 | yes | sets_681.tsv |
| 240 | lead/dropped611/raw/sets_611.tsv | 241 | 10 | yes | sets_681.tsv |
| 241 | lead/dropped611/raw/sets_611.tsv | 242 | 10 | yes | sets_681.tsv |
| 242 | lead/dropped611/raw/sets_611.tsv | 243 | 10 | yes | sets_681.tsv |
| 243 | lead/dropped611/raw/sets_611.tsv | 244 | 10 | yes | sets_681.tsv |
| 244 | lead/dropped611/raw/sets_611.tsv | 245 | 10 | yes | sets_681.tsv |
| 245 | lead/dropped611/raw/sets_611.tsv | 246 | 10 | yes | sets_681.tsv |
| 246 | lead/dropped611/raw/sets_611.tsv | 247 | 10 | yes | sets_681.tsv |
| 247 | lead/dropped611/raw/sets_611.tsv | 248 | 10 | yes | sets_681.tsv |
| 248 | lead/dropped611/raw/sets_611.tsv | 249 | 10 | yes | sets_681.tsv |
| 249 | lead/dropped611/raw/sets_611.tsv | 250 | 10 | yes | sets_681.tsv |
| 250 | lead/dropped611/raw/sets_611.tsv | 251 | 10 | yes | sets_681.tsv |
| 251 | lead/dropped611/raw/sets_611.tsv | 252 | 10 | yes | sets_681.tsv |
| 252 | lead/dropped611/raw/sets_611.tsv | 253 | 10 | yes | sets_681.tsv |
| 253 | lead/dropped611/raw/sets_611.tsv | 254 | 10 | yes | sets_681.tsv |
| 254 | lead/dropped611/raw/sets_611.tsv | 255 | 10 | yes | sets_681.tsv |
| 255 | lead/dropped611/raw/sets_611.tsv | 256 | 10 | yes | sets_681.tsv |
| 256 | lead/dropped611/raw/sets_611.tsv | 257 | 10 | yes | sets_681.tsv |
| 257 | lead/dropped611/raw/sets_611.tsv | 258 | 10 | yes | sets_681.tsv |
| 258 | lead/dropped611/raw/sets_611.tsv | 259 | 10 | yes | sets_681.tsv |
| 259 | lead/dropped611/raw/sets_611.tsv | 260 | 10 | yes | sets_681.tsv |
| 260 | lead/dropped611/raw/sets_611.tsv | 261 | 10 | yes | sets_681.tsv |
| 261 | lead/dropped611/raw/sets_611.tsv | 262 | 10 | yes | sets_681.tsv |
| 262 | lead/dropped611/raw/sets_611.tsv | 263 | 10 | yes | sets_681.tsv |
| 263 | lead/dropped611/raw/sets_611.tsv | 264 | 10 | yes | sets_681.tsv |
| 264 | lead/dropped611/raw/sets_611.tsv | 265 | 10 | yes | sets_681.tsv |
| 265 | lead/dropped611/raw/sets_611.tsv | 266 | 10 | yes | sets_681.tsv |
| 266 | lead/dropped611/raw/sets_611.tsv | 267 | 10 | yes | sets_681.tsv |
| 267 | lead/dropped611/raw/sets_611.tsv | 268 | 10 | yes | sets_681.tsv |
| 268 | lead/dropped611/raw/sets_611.tsv | 269 | 10 | yes | sets_681.tsv |
| 269 | lead/dropped611/raw/sets_611.tsv | 270 | 10 | yes | sets_681.tsv |
| 270 | lead/dropped611/raw/sets_611.tsv | 271 | 10 | yes | sets_681.tsv |
| 271 | lead/dropped611/raw/sets_611.tsv | 272 | 10 | yes | sets_681.tsv |
| 272 | lead/dropped611/raw/sets_611.tsv | 273 | 10 | yes | sets_681.tsv |
| 273 | lead/dropped611/raw/sets_611.tsv | 274 | 10 | yes | sets_681.tsv |
| 274 | lead/dropped611/raw/sets_611.tsv | 275 | 10 | yes | sets_681.tsv |
| 275 | lead/dropped611/raw/sets_611.tsv | 276 | 10 | yes | sets_681.tsv |
| 276 | lead/dropped611/raw/sets_611.tsv | 277 | 10 | yes | sets_681.tsv |
| 277 | lead/dropped611/raw/sets_611.tsv | 278 | 10 | yes | sets_681.tsv |
| 278 | lead/dropped611/raw/sets_611.tsv | 279 | 10 | yes | sets_681.tsv |
| 279 | lead/dropped611/raw/sets_611.tsv | 280 | 10 | yes | sets_681.tsv |
| 280 | lead/dropped611/raw/sets_611.tsv | 281 | 10 | yes | sets_681.tsv |
| 281 | lead/dropped611/raw/sets_611.tsv | 282 | 10 | yes | sets_681.tsv |
| 282 | lead/dropped611/raw/sets_611.tsv | 283 | 10 | yes | sets_681.tsv |
| 283 | lead/dropped611/raw/sets_611.tsv | 284 | 10 | yes | sets_681.tsv |
| 284 | lead/dropped611/raw/sets_611.tsv | 285 | 10 | yes | sets_681.tsv |
| 285 | lead/dropped611/raw/sets_611.tsv | 286 | 10 | yes | sets_681.tsv |
| 286 | lead/dropped611/raw/sets_611.tsv | 287 | 10 | yes | sets_681.tsv |
| 287 | lead/dropped611/raw/sets_611.tsv | 288 | 10 | yes | sets_681.tsv |
| 288 | lead/dropped611/raw/sets_611.tsv | 289 | 10 | yes | sets_681.tsv |
| 289 | lead/dropped611/raw/sets_611.tsv | 290 | 10 | yes | sets_681.tsv |
| 290 | lead/dropped611/raw/sets_611.tsv | 291 | 10 | yes | sets_681.tsv |
| 291 | lead/dropped611/raw/sets_611.tsv | 292 | 10 | yes | sets_681.tsv |
| 292 | lead/dropped611/raw/sets_611.tsv | 293 | 10 | yes | sets_681.tsv |
| 293 | lead/dropped611/raw/sets_611.tsv | 294 | 10 | yes | sets_681.tsv |
| 294 | lead/dropped611/raw/sets_611.tsv | 295 | 10 | yes | sets_681.tsv |
| 295 | lead/dropped611/raw/sets_611.tsv | 296 | 10 | yes | sets_681.tsv |
| 296 | lead/dropped611/raw/sets_611.tsv | 297 | 10 | yes | sets_681.tsv |
| 297 | lead/dropped611/raw/sets_611.tsv | 298 | 10 | yes | sets_681.tsv |
| 298 | lead/dropped611/raw/sets_611.tsv | 299 | 10 | yes | sets_681.tsv |
| 299 | lead/dropped611/raw/sets_611.tsv | 300 | 10 | yes | sets_681.tsv |
| 300 | lead/dropped611/raw/sets_611.tsv | 301 | 10 | yes | sets_681.tsv |
| 301 | lead/dropped611/raw/sets_611.tsv | 302 | 10 | yes | sets_681.tsv |
| 302 | lead/dropped611/raw/sets_611.tsv | 303 | 10 | yes | sets_681.tsv |
| 303 | lead/dropped611/raw/sets_611.tsv | 304 | 10 | yes | sets_681.tsv |
| 304 | lead/dropped611/raw/sets_611.tsv | 305 | 10 | yes | sets_681.tsv |
| 305 | lead/dropped611/raw/sets_611.tsv | 306 | 10 | yes | sets_681.tsv |
| 306 | lead/dropped611/raw/sets_611.tsv | 307 | 10 | yes | sets_681.tsv |
| 307 | lead/dropped611/raw/sets_611.tsv | 308 | 10 | yes | sets_681.tsv |
| 308 | lead/dropped611/raw/sets_611.tsv | 309 | 10 | yes | sets_681.tsv |
| 309 | lead/dropped611/raw/sets_611.tsv | 310 | 10 | yes | sets_681.tsv |
| 310 | lead/dropped611/raw/sets_611.tsv | 311 | 10 | yes | sets_681.tsv |
| 311 | lead/dropped611/raw/sets_611.tsv | 312 | 10 | yes | sets_681.tsv |
| 312 | lead/dropped611/raw/sets_611.tsv | 313 | 10 | yes | sets_681.tsv |
| 313 | lead/dropped611/raw/sets_611.tsv | 314 | 10 | yes | sets_681.tsv |
| 314 | lead/dropped611/raw/sets_611.tsv | 315 | 10 | yes | sets_681.tsv |
| 315 | lead/dropped611/raw/sets_611.tsv | 316 | 10 | yes | sets_681.tsv |
| 316 | lead/dropped611/raw/sets_611.tsv | 317 | 10 | yes | sets_681.tsv |
| 317 | lead/dropped611/raw/sets_611.tsv | 318 | 10 | yes | sets_681.tsv |
| 318 | lead/dropped611/raw/sets_611.tsv | 319 | 10 | yes | sets_681.tsv |
| 319 | lead/dropped611/raw/sets_611.tsv | 320 | 10 | yes | sets_681.tsv |
| 320 | lead/dropped611/raw/sets_611.tsv | 321 | 10 | yes | sets_681.tsv |
| 321 | lead/dropped611/raw/sets_611.tsv | 322 | 10 | yes | sets_681.tsv |
| 322 | lead/dropped611/raw/sets_611.tsv | 323 | 10 | yes | sets_681.tsv |
| 323 | lead/dropped611/raw/sets_611.tsv | 324 | 10 | yes | sets_681.tsv |
| 324 | lead/dropped611/raw/sets_611.tsv | 325 | 10 | yes | sets_681.tsv |
| 325 | lead/dropped611/raw/sets_611.tsv | 326 | 10 | yes | sets_681.tsv |
| 326 | lead/dropped611/raw/sets_611.tsv | 327 | 10 | yes | sets_681.tsv |
| 327 | lead/dropped611/raw/sets_611.tsv | 328 | 10 | yes | sets_681.tsv |
| 328 | lead/dropped611/raw/sets_611.tsv | 329 | 10 | yes | sets_681.tsv |
| 329 | lead/dropped611/raw/sets_611.tsv | 330 | 10 | yes | sets_681.tsv |
| 330 | lead/dropped611/raw/sets_611.tsv | 331 | 10 | yes | sets_681.tsv |
| 331 | lead/dropped611/raw/sets_611.tsv | 332 | 10 | yes | sets_681.tsv |
| 332 | lead/dropped611/raw/sets_611.tsv | 333 | 10 | yes | sets_681.tsv |
| 333 | lead/dropped611/raw/sets_611.tsv | 334 | 10 | yes | sets_681.tsv |
| 334 | lead/dropped611/raw/sets_611.tsv | 335 | 10 | yes | sets_681.tsv |
| 335 | lead/dropped611/raw/sets_611.tsv | 336 | 10 | yes | sets_681.tsv |
| 336 | lead/dropped611/raw/sets_611.tsv | 337 | 10 | yes | sets_681.tsv |
| 337 | lead/dropped611/raw/sets_611.tsv | 338 | 10 | yes | sets_681.tsv |
| 338 | lead/dropped611/raw/sets_611.tsv | 339 | 10 | yes | sets_681.tsv |
| 339 | lead/dropped611/raw/sets_611.tsv | 340 | 10 | yes | sets_681.tsv |
| 340 | lead/dropped611/raw/sets_611.tsv | 341 | 10 | yes | sets_681.tsv |
| 341 | lead/dropped611/raw/sets_611.tsv | 342 | 10 | yes | sets_681.tsv |
| 342 | lead/dropped611/raw/sets_611.tsv | 343 | 10 | yes | sets_681.tsv |
| 343 | lead/dropped611/raw/sets_611.tsv | 344 | 10 | yes | sets_681.tsv |
| 344 | lead/dropped611/raw/sets_611.tsv | 345 | 10 | yes | sets_681.tsv |
| 345 | lead/dropped611/raw/sets_611.tsv | 346 | 10 | yes | sets_681.tsv |
| 346 | lead/dropped611/raw/sets_611.tsv | 347 | 10 | yes | sets_681.tsv |
| 347 | lead/dropped611/raw/sets_611.tsv | 348 | 10 | yes | sets_681.tsv |
| 348 | lead/dropped611/raw/sets_611.tsv | 349 | 10 | yes | sets_681.tsv |
| 349 | lead/dropped611/raw/sets_611.tsv | 350 | 10 | yes | sets_681.tsv |
| 350 | lead/dropped611/raw/sets_611.tsv | 351 | 10 | yes | sets_681.tsv |
| 351 | lead/dropped611/raw/sets_611.tsv | 352 | 10 | yes | sets_681.tsv |
| 352 | lead/dropped611/raw/sets_611.tsv | 353 | 10 | yes | sets_681.tsv |
| 353 | lead/dropped611/raw/sets_611.tsv | 354 | 10 | yes | sets_681.tsv |
| 354 | lead/dropped611/raw/sets_611.tsv | 355 | 10 | yes | sets_681.tsv |
| 355 | lead/dropped611/raw/sets_611.tsv | 356 | 10 | yes | sets_681.tsv |
| 356 | lead/dropped611/raw/sets_611.tsv | 357 | 10 | yes | sets_681.tsv |
| 357 | lead/dropped611/raw/sets_611.tsv | 358 | 10 | yes | sets_681.tsv |
| 358 | lead/dropped611/raw/sets_611.tsv | 359 | 10 | yes | sets_681.tsv |
| 359 | lead/dropped611/raw/sets_611.tsv | 360 | 10 | yes | sets_681.tsv |
| 360 | lead/dropped611/raw/sets_611.tsv | 361 | 10 | yes | sets_681.tsv |
| 361 | lead/dropped611/raw/sets_611.tsv | 362 | 10 | yes | sets_681.tsv |
| 362 | lead/dropped611/raw/sets_611.tsv | 363 | 10 | yes | sets_681.tsv |
| 363 | lead/dropped611/raw/sets_611.tsv | 364 | 10 | yes | sets_681.tsv |
| 364 | lead/dropped611/raw/sets_611.tsv | 365 | 10 | yes | sets_681.tsv |
| 365 | lead/dropped611/raw/sets_611.tsv | 366 | 10 | yes | sets_681.tsv |
| 366 | lead/dropped611/raw/sets_611.tsv | 367 | 10 | yes | sets_681.tsv |
| 367 | lead/dropped611/raw/sets_611.tsv | 368 | 10 | yes | sets_681.tsv |
| 368 | lead/dropped611/raw/sets_611.tsv | 369 | 10 | yes | sets_681.tsv |
| 369 | lead/dropped611/raw/sets_611.tsv | 370 | 10 | yes | sets_681.tsv |
| 370 | lead/dropped611/raw/sets_611.tsv | 371 | 10 | yes | sets_681.tsv |
| 371 | lead/dropped611/raw/sets_611.tsv | 372 | 10 | yes | sets_681.tsv |
| 372 | lead/dropped611/raw/sets_611.tsv | 373 | 10 | yes | sets_681.tsv |
| 373 | lead/dropped611/raw/sets_611.tsv | 374 | 10 | yes | sets_681.tsv |
| 374 | lead/dropped611/raw/sets_611.tsv | 375 | 10 | yes | sets_681.tsv |
| 375 | lead/dropped611/raw/sets_611.tsv | 376 | 10 | yes | sets_681.tsv |
| 376 | lead/dropped611/raw/sets_611.tsv | 377 | 10 | yes | sets_681.tsv |
| 377 | lead/dropped611/raw/sets_611.tsv | 378 | 10 | yes | sets_681.tsv |
| 378 | lead/dropped611/raw/sets_611.tsv | 379 | 10 | yes | sets_681.tsv |
| 379 | lead/dropped611/raw/sets_611.tsv | 380 | 10 | yes | sets_681.tsv |
| 380 | lead/dropped611/raw/sets_611.tsv | 381 | 10 | yes | sets_681.tsv |
| 381 | lead/dropped611/raw/sets_611.tsv | 382 | 10 | yes | sets_681.tsv |
| 382 | lead/dropped611/raw/sets_611.tsv | 383 | 10 | yes | sets_681.tsv |
| 383 | lead/dropped611/raw/sets_611.tsv | 384 | 10 | yes | sets_681.tsv |
| 384 | lead/dropped611/raw/sets_611.tsv | 385 | 10 | yes | sets_681.tsv |
| 385 | lead/dropped611/raw/sets_611.tsv | 386 | 10 | yes | sets_681.tsv |
| 386 | lead/dropped611/raw/sets_611.tsv | 387 | 10 | yes | sets_681.tsv |
| 387 | lead/dropped611/raw/sets_611.tsv | 388 | 10 | yes | sets_681.tsv |
| 388 | lead/dropped611/raw/sets_611.tsv | 389 | 10 | yes | sets_681.tsv |
| 389 | lead/dropped611/raw/sets_611.tsv | 390 | 10 | yes | sets_681.tsv |
| 390 | lead/dropped611/raw/sets_611.tsv | 391 | 10 | yes | sets_681.tsv |
| 391 | lead/dropped611/raw/sets_611.tsv | 392 | 10 | yes | sets_681.tsv |
| 392 | lead/dropped611/raw/sets_611.tsv | 393 | 10 | yes | sets_681.tsv |
| 393 | lead/dropped611/raw/sets_611.tsv | 394 | 10 | yes | sets_681.tsv |
| 394 | lead/dropped611/raw/sets_611.tsv | 395 | 10 | yes | sets_681.tsv |
| 395 | lead/dropped611/raw/sets_611.tsv | 396 | 10 | yes | sets_681.tsv |
| 396 | lead/dropped611/raw/sets_611.tsv | 397 | 10 | yes | sets_681.tsv |
| 397 | lead/dropped611/raw/sets_611.tsv | 398 | 10 | yes | sets_681.tsv |
| 398 | lead/dropped611/raw/sets_611.tsv | 399 | 10 | yes | sets_681.tsv |
| 399 | lead/dropped611/raw/sets_611.tsv | 400 | 10 | yes | sets_681.tsv |
| 400 | lead/dropped611/raw/sets_611.tsv | 401 | 10 | yes | sets_681.tsv |
| 401 | lead/dropped611/raw/sets_611.tsv | 402 | 10 | yes | sets_681.tsv |
| 402 | lead/dropped611/raw/sets_611.tsv | 403 | 10 | yes | sets_681.tsv |
| 403 | lead/dropped611/raw/sets_611.tsv | 404 | 10 | yes | sets_681.tsv |
| 404 | lead/dropped611/raw/sets_611.tsv | 405 | 10 | yes | sets_681.tsv |
| 405 | lead/dropped611/raw/sets_611.tsv | 406 | 10 | yes | sets_681.tsv |
| 406 | lead/dropped611/raw/sets_611.tsv | 407 | 10 | yes | sets_681.tsv |
| 407 | lead/dropped611/raw/sets_611.tsv | 408 | 10 | yes | sets_681.tsv |
| 408 | lead/dropped611/raw/sets_611.tsv | 409 | 10 | yes | sets_681.tsv |
| 409 | lead/dropped611/raw/sets_611.tsv | 410 | 10 | yes | sets_681.tsv |
| 410 | lead/dropped611/raw/sets_611.tsv | 411 | 10 | yes | sets_681.tsv |
| 411 | lead/dropped611/raw/sets_611.tsv | 412 | 10 | yes | sets_681.tsv |
| 412 | lead/dropped611/raw/sets_611.tsv | 413 | 10 | yes | sets_681.tsv |
| 413 | lead/dropped611/raw/sets_611.tsv | 414 | 10 | yes | sets_681.tsv |
| 414 | lead/dropped611/raw/sets_611.tsv | 415 | 10 | yes | sets_681.tsv |
| 415 | lead/dropped611/raw/sets_611.tsv | 416 | 10 | yes | sets_681.tsv |
| 416 | lead/dropped611/raw/sets_611.tsv | 417 | 10 | yes | sets_681.tsv |
| 417 | lead/dropped611/raw/sets_611.tsv | 418 | 10 | yes | sets_681.tsv |
| 418 | lead/dropped611/raw/sets_611.tsv | 419 | 10 | yes | sets_681.tsv |
| 419 | lead/dropped611/raw/sets_611.tsv | 420 | 10 | yes | sets_681.tsv |
| 420 | lead/dropped611/raw/sets_611.tsv | 421 | 10 | yes | sets_681.tsv |
| 421 | lead/dropped611/raw/sets_611.tsv | 422 | 10 | yes | sets_681.tsv |
| 422 | lead/dropped611/raw/sets_611.tsv | 423 | 10 | yes | sets_681.tsv |
| 423 | lead/dropped611/raw/sets_611.tsv | 424 | 10 | yes | sets_681.tsv |
| 424 | lead/dropped611/raw/sets_611.tsv | 425 | 10 | yes | sets_681.tsv |
| 425 | lead/dropped611/raw/sets_611.tsv | 426 | 10 | yes | sets_681.tsv |
| 426 | lead/dropped611/raw/sets_611.tsv | 427 | 10 | yes | sets_681.tsv |
| 427 | lead/dropped611/raw/sets_611.tsv | 428 | 10 | yes | sets_681.tsv |
| 428 | lead/dropped611/raw/sets_611.tsv | 429 | 10 | yes | sets_681.tsv |
| 429 | lead/dropped611/raw/sets_611.tsv | 430 | 10 | yes | sets_681.tsv |
| 430 | lead/dropped611/raw/sets_611.tsv | 431 | 10 | yes | sets_681.tsv |
| 431 | lead/dropped611/raw/sets_611.tsv | 432 | 10 | yes | sets_681.tsv |
| 432 | lead/dropped611/raw/sets_611.tsv | 433 | 10 | yes | sets_681.tsv |
| 433 | lead/dropped611/raw/sets_611.tsv | 434 | 10 | yes | sets_681.tsv |
| 434 | lead/dropped611/raw/sets_611.tsv | 435 | 10 | yes | sets_681.tsv |
| 435 | lead/dropped611/raw/sets_611.tsv | 436 | 10 | yes | sets_681.tsv |
| 436 | lead/dropped611/raw/sets_611.tsv | 437 | 10 | yes | sets_681.tsv |
| 437 | lead/dropped611/raw/sets_611.tsv | 438 | 10 | yes | sets_681.tsv |
| 438 | lead/dropped611/raw/sets_611.tsv | 439 | 10 | yes | sets_681.tsv |
| 439 | lead/dropped611/raw/sets_611.tsv | 440 | 10 | yes | sets_681.tsv |
| 440 | lead/dropped611/raw/sets_611.tsv | 441 | 10 | yes | sets_681.tsv |
| 441 | lead/dropped611/raw/sets_611.tsv | 442 | 10 | yes | sets_681.tsv |
| 442 | lead/dropped611/raw/sets_611.tsv | 443 | 10 | yes | sets_681.tsv |
| 443 | lead/dropped611/raw/sets_611.tsv | 444 | 10 | yes | sets_681.tsv |
| 444 | lead/dropped611/raw/sets_611.tsv | 445 | 10 | yes | sets_681.tsv |
| 445 | lead/dropped611/raw/sets_611.tsv | 446 | 10 | yes | sets_681.tsv |
| 446 | lead/dropped611/raw/sets_611.tsv | 447 | 10 | yes | sets_681.tsv |
| 447 | lead/dropped611/raw/sets_611.tsv | 448 | 10 | yes | sets_681.tsv |
| 448 | lead/dropped611/raw/sets_611.tsv | 449 | 10 | yes | sets_681.tsv |
| 449 | lead/dropped611/raw/sets_611.tsv | 450 | 10 | yes | sets_681.tsv |
| 450 | lead/dropped611/raw/sets_611.tsv | 451 | 10 | yes | sets_681.tsv |
| 451 | lead/dropped611/raw/sets_611.tsv | 452 | 10 | yes | sets_681.tsv |
| 452 | lead/dropped611/raw/sets_611.tsv | 453 | 10 | yes | sets_681.tsv |
| 453 | lead/dropped611/raw/sets_611.tsv | 454 | 10 | yes | sets_681.tsv |
| 454 | lead/dropped611/raw/sets_611.tsv | 455 | 10 | yes | sets_681.tsv |
| 455 | lead/dropped611/raw/sets_611.tsv | 456 | 10 | yes | sets_681.tsv |
| 456 | lead/dropped611/raw/sets_611.tsv | 457 | 10 | yes | sets_681.tsv |
| 457 | lead/dropped611/raw/sets_611.tsv | 458 | 10 | yes | sets_681.tsv |
| 458 | lead/dropped611/raw/sets_611.tsv | 459 | 10 | yes | sets_681.tsv |
| 459 | lead/dropped611/raw/sets_611.tsv | 460 | 10 | yes | sets_681.tsv |
| 460 | lead/dropped611/raw/sets_611.tsv | 461 | 10 | yes | sets_681.tsv |
| 461 | lead/dropped611/raw/sets_611.tsv | 462 | 10 | yes | sets_681.tsv |
| 462 | lead/dropped611/raw/sets_611.tsv | 463 | 10 | yes | sets_681.tsv |
| 463 | lead/dropped611/raw/sets_611.tsv | 464 | 10 | yes | sets_681.tsv |
| 464 | lead/dropped611/raw/sets_611.tsv | 465 | 10 | yes | sets_681.tsv |
| 465 | lead/dropped611/raw/sets_611.tsv | 466 | 10 | yes | sets_681.tsv |
| 466 | lead/dropped611/raw/sets_611.tsv | 467 | 10 | yes | sets_681.tsv |
| 467 | lead/dropped611/raw/sets_611.tsv | 468 | 10 | yes | sets_681.tsv |
| 468 | lead/dropped611/raw/sets_611.tsv | 469 | 10 | yes | sets_681.tsv |
| 469 | lead/dropped611/raw/sets_611.tsv | 470 | 10 | yes | sets_681.tsv |
| 470 | lead/dropped611/raw/sets_611.tsv | 471 | 10 | yes | sets_681.tsv |
| 471 | lead/dropped611/raw/sets_611.tsv | 472 | 10 | yes | sets_681.tsv |
| 472 | lead/dropped611/raw/sets_611.tsv | 473 | 10 | yes | sets_681.tsv |
| 473 | lead/dropped611/raw/sets_611.tsv | 474 | 10 | yes | sets_681.tsv |
| 474 | lead/dropped611/raw/sets_611.tsv | 475 | 10 | yes | sets_681.tsv |
| 475 | lead/dropped611/raw/sets_611.tsv | 476 | 10 | yes | sets_681.tsv |
| 476 | lead/dropped611/raw/sets_611.tsv | 477 | 10 | yes | sets_681.tsv |
| 477 | lead/dropped611/raw/sets_611.tsv | 478 | 10 | yes | sets_681.tsv |
| 478 | lead/dropped611/raw/sets_611.tsv | 479 | 10 | yes | sets_681.tsv |
| 479 | lead/dropped611/raw/sets_611.tsv | 480 | 10 | yes | sets_681.tsv |
| 480 | lead/dropped611/raw/sets_611.tsv | 481 | 10 | yes | sets_681.tsv |
| 481 | lead/dropped611/raw/sets_611.tsv | 482 | 10 | yes | sets_681.tsv |
| 482 | lead/dropped611/raw/sets_611.tsv | 483 | 10 | yes | sets_681.tsv |
| 483 | lead/dropped611/raw/sets_611.tsv | 484 | 10 | yes | sets_681.tsv |
| 484 | lead/dropped611/raw/sets_611.tsv | 485 | 10 | yes | sets_681.tsv |
| 485 | lead/dropped611/raw/sets_611.tsv | 486 | 10 | yes | sets_681.tsv |
| 486 | lead/dropped611/raw/sets_611.tsv | 487 | 10 | yes | sets_681.tsv |
| 487 | lead/dropped611/raw/sets_611.tsv | 488 | 10 | yes | sets_681.tsv |
| 488 | lead/dropped611/raw/sets_611.tsv | 489 | 10 | yes | sets_681.tsv |
| 489 | lead/dropped611/raw/sets_611.tsv | 490 | 10 | yes | sets_681.tsv |
| 490 | lead/dropped611/raw/sets_611.tsv | 491 | 10 | yes | sets_681.tsv |
| 491 | lead/dropped611/raw/sets_611.tsv | 492 | 10 | yes | sets_681.tsv |
| 492 | lead/dropped611/raw/sets_611.tsv | 493 | 10 | yes | sets_681.tsv |
| 493 | lead/dropped611/raw/sets_611.tsv | 494 | 10 | yes | sets_681.tsv |
| 494 | lead/dropped611/raw/sets_611.tsv | 495 | 10 | yes | sets_681.tsv |
| 495 | lead/dropped611/raw/sets_611.tsv | 496 | 10 | yes | sets_681.tsv |
| 496 | lead/dropped611/raw/sets_611.tsv | 497 | 10 | yes | sets_681.tsv |
| 497 | lead/dropped611/raw/sets_611.tsv | 498 | 10 | yes | sets_681.tsv |
| 498 | lead/dropped611/raw/sets_611.tsv | 499 | 10 | yes | sets_681.tsv |
| 499 | lead/dropped611/raw/sets_611.tsv | 500 | 10 | yes | sets_681.tsv |
| 500 | lead/dropped611/raw/sets_611.tsv | 501 | 10 | yes | sets_681.tsv |
| 501 | lead/dropped611/raw/sets_611.tsv | 502 | 10 | yes | sets_681.tsv |
| 502 | lead/dropped611/raw/sets_611.tsv | 503 | 10 | yes | sets_681.tsv |
| 503 | lead/dropped611/raw/sets_611.tsv | 504 | 10 | yes | sets_681.tsv |
| 504 | lead/dropped611/raw/sets_611.tsv | 505 | 10 | yes | sets_681.tsv |
| 505 | lead/dropped611/raw/sets_611.tsv | 506 | 10 | yes | sets_681.tsv |
| 506 | lead/dropped611/raw/sets_611.tsv | 507 | 10 | yes | sets_681.tsv |
| 507 | lead/dropped611/raw/sets_611.tsv | 508 | 10 | yes | sets_681.tsv |
| 508 | lead/dropped611/raw/sets_611.tsv | 509 | 10 | yes | sets_681.tsv |
| 509 | lead/dropped611/raw/sets_611.tsv | 510 | 10 | yes | sets_681.tsv |
| 510 | lead/dropped611/raw/sets_611.tsv | 511 | 10 | yes | sets_681.tsv |
| 511 | lead/dropped611/raw/sets_611.tsv | 512 | 10 | yes | sets_681.tsv |
| 512 | lead/dropped611/raw/sets_611.tsv | 513 | 10 | yes | sets_681.tsv |
| 513 | lead/dropped611/raw/sets_611.tsv | 514 | 10 | yes | sets_681.tsv |
| 514 | lead/dropped611/raw/sets_611.tsv | 515 | 10 | yes | sets_681.tsv |
| 515 | lead/dropped611/raw/sets_611.tsv | 516 | 10 | yes | sets_681.tsv |
| 516 | lead/dropped611/raw/sets_611.tsv | 517 | 10 | yes | sets_681.tsv |
| 517 | lead/dropped611/raw/sets_611.tsv | 518 | 10 | yes | sets_681.tsv |
| 518 | lead/dropped611/raw/sets_611.tsv | 519 | 10 | yes | sets_681.tsv |
| 519 | lead/dropped611/raw/sets_611.tsv | 520 | 10 | yes | sets_681.tsv |
| 520 | lead/dropped611/raw/sets_611.tsv | 521 | 10 | yes | sets_681.tsv |
| 521 | lead/dropped611/raw/sets_611.tsv | 522 | 10 | yes | sets_681.tsv |
| 522 | lead/dropped611/raw/sets_611.tsv | 523 | 10 | yes | sets_681.tsv |
| 523 | lead/dropped611/raw/sets_611.tsv | 524 | 10 | yes | sets_681.tsv |
| 524 | lead/dropped611/raw/sets_611.tsv | 525 | 10 | yes | sets_681.tsv |
| 525 | lead/dropped611/raw/sets_611.tsv | 526 | 10 | yes | sets_681.tsv |
| 526 | lead/dropped611/raw/sets_611.tsv | 527 | 10 | yes | sets_681.tsv |
| 527 | lead/dropped611/raw/sets_611.tsv | 528 | 10 | yes | sets_681.tsv |
| 528 | lead/dropped611/raw/sets_611.tsv | 529 | 10 | yes | sets_681.tsv |
| 529 | lead/dropped611/raw/sets_611.tsv | 530 | 10 | yes | sets_681.tsv |
| 530 | lead/dropped611/raw/sets_611.tsv | 531 | 10 | yes | sets_681.tsv |
| 531 | lead/dropped611/raw/sets_611.tsv | 532 | 10 | yes | sets_681.tsv |
| 532 | lead/dropped611/raw/sets_611.tsv | 533 | 10 | yes | sets_681.tsv |
| 533 | lead/dropped611/raw/sets_611.tsv | 534 | 10 | yes | sets_681.tsv |
| 534 | lead/dropped611/raw/sets_611.tsv | 535 | 10 | yes | sets_681.tsv |
| 535 | lead/dropped611/raw/sets_611.tsv | 536 | 10 | yes | sets_681.tsv |
| 536 | lead/dropped611/raw/sets_611.tsv | 537 | 10 | yes | sets_681.tsv |
| 537 | lead/dropped611/raw/sets_611.tsv | 538 | 10 | yes | sets_681.tsv |
| 538 | lead/dropped611/raw/sets_611.tsv | 539 | 10 | yes | sets_681.tsv |
| 539 | lead/dropped611/raw/sets_611.tsv | 540 | 10 | yes | sets_681.tsv |
| 540 | lead/dropped611/raw/sets_611.tsv | 541 | 10 | yes | sets_681.tsv |
| 541 | lead/dropped611/raw/sets_611.tsv | 542 | 10 | yes | sets_681.tsv |
| 542 | lead/dropped611/raw/sets_611.tsv | 543 | 10 | yes | sets_681.tsv |
| 543 | lead/dropped611/raw/sets_611.tsv | 544 | 10 | yes | sets_681.tsv |
| 544 | lead/dropped611/raw/sets_611.tsv | 545 | 10 | yes | sets_681.tsv |
| 545 | lead/dropped611/raw/sets_611.tsv | 546 | 10 | yes | sets_681.tsv |
| 546 | lead/dropped611/raw/sets_611.tsv | 547 | 10 | yes | sets_681.tsv |
| 547 | lead/dropped611/raw/sets_611.tsv | 548 | 10 | yes | sets_681.tsv |
| 548 | lead/dropped611/raw/sets_611.tsv | 549 | 10 | yes | sets_681.tsv |
| 549 | lead/dropped611/raw/sets_611.tsv | 550 | 10 | yes | sets_681.tsv |
| 550 | lead/dropped611/raw/sets_611.tsv | 551 | 10 | yes | sets_681.tsv |
| 551 | lead/dropped611/raw/sets_611.tsv | 552 | 10 | yes | sets_681.tsv |
| 552 | lead/dropped611/raw/sets_611.tsv | 553 | 10 | yes | sets_681.tsv |
| 553 | lead/dropped611/raw/sets_611.tsv | 554 | 10 | yes | sets_681.tsv |
| 554 | lead/dropped611/raw/sets_611.tsv | 555 | 10 | yes | sets_681.tsv |
| 555 | lead/dropped611/raw/sets_611.tsv | 556 | 10 | yes | sets_681.tsv |
| 556 | lead/dropped611/raw/sets_611.tsv | 557 | 10 | yes | sets_681.tsv |
| 557 | lead/dropped611/raw/sets_611.tsv | 558 | 10 | yes | sets_681.tsv |
| 558 | lead/dropped611/raw/sets_611.tsv | 559 | 10 | yes | sets_681.tsv |
| 559 | lead/dropped611/raw/sets_611.tsv | 560 | 10 | yes | sets_681.tsv |
| 560 | lead/dropped611/raw/sets_611.tsv | 561 | 10 | yes | sets_681.tsv |
| 561 | lead/dropped611/raw/sets_611.tsv | 562 | 10 | yes | sets_681.tsv |
| 562 | lead/dropped611/raw/sets_611.tsv | 563 | 10 | yes | sets_681.tsv |
| 563 | lead/dropped611/raw/sets_611.tsv | 564 | 10 | yes | sets_681.tsv |
| 564 | lead/dropped611/raw/sets_611.tsv | 565 | 10 | yes | sets_681.tsv |
| 565 | lead/dropped611/raw/sets_611.tsv | 566 | 10 | yes | sets_681.tsv |
| 566 | lead/dropped611/raw/sets_611.tsv | 567 | 10 | yes | sets_681.tsv |
| 567 | lead/dropped611/raw/sets_611.tsv | 568 | 10 | yes | sets_681.tsv |
| 568 | lead/dropped611/raw/sets_611.tsv | 569 | 10 | yes | sets_681.tsv |
| 569 | lead/dropped611/raw/sets_611.tsv | 570 | 10 | yes | sets_681.tsv |
| 570 | lead/dropped611/raw/sets_611.tsv | 571 | 10 | yes | sets_681.tsv |
| 571 | lead/dropped611/raw/sets_611.tsv | 572 | 10 | yes | sets_681.tsv |
| 572 | lead/dropped611/raw/sets_611.tsv | 573 | 10 | yes | sets_681.tsv |
| 573 | lead/dropped611/raw/sets_611.tsv | 574 | 10 | yes | sets_681.tsv |
| 574 | lead/dropped611/raw/sets_611.tsv | 575 | 10 | yes | sets_681.tsv |
| 575 | lead/dropped611/raw/sets_611.tsv | 576 | 10 | yes | sets_681.tsv |
| 576 | lead/dropped611/raw/sets_611.tsv | 577 | 10 | yes | sets_681.tsv |
| 577 | lead/dropped611/raw/sets_611.tsv | 578 | 10 | yes | sets_681.tsv |
| 578 | lead/dropped611/raw/sets_611.tsv | 579 | 10 | yes | sets_681.tsv |
| 579 | lead/dropped611/raw/sets_611.tsv | 580 | 10 | yes | sets_681.tsv |
| 580 | lead/dropped611/raw/sets_611.tsv | 581 | 10 | yes | sets_681.tsv |
| 581 | lead/dropped611/raw/sets_611.tsv | 582 | 10 | yes | sets_681.tsv |
| 582 | lead/dropped611/raw/sets_611.tsv | 583 | 10 | yes | sets_681.tsv |
| 583 | lead/dropped611/raw/sets_611.tsv | 584 | 10 | yes | sets_681.tsv |
| 584 | lead/dropped611/raw/sets_611.tsv | 585 | 10 | yes | sets_681.tsv |
| 585 | lead/dropped611/raw/sets_611.tsv | 586 | 10 | yes | sets_681.tsv |
| 586 | lead/dropped611/raw/sets_611.tsv | 587 | 10 | yes | sets_681.tsv |
| 587 | lead/dropped611/raw/sets_611.tsv | 588 | 10 | yes | sets_681.tsv |
| 588 | lead/dropped611/raw/sets_611.tsv | 589 | 10 | yes | sets_681.tsv |
| 589 | lead/dropped611/raw/sets_611.tsv | 590 | 10 | yes | sets_681.tsv |
| 590 | lead/dropped611/raw/sets_611.tsv | 591 | 10 | yes | sets_681.tsv |
| 591 | lead/dropped611/raw/sets_611.tsv | 592 | 10 | yes | sets_681.tsv |
| 592 | lead/dropped611/raw/sets_611.tsv | 593 | 10 | yes | sets_681.tsv |
| 593 | lead/dropped611/raw/sets_611.tsv | 594 | 10 | yes | sets_681.tsv |
| 594 | lead/dropped611/raw/sets_611.tsv | 595 | 10 | yes | sets_681.tsv |
| 595 | lead/dropped611/raw/sets_611.tsv | 596 | 10 | yes | sets_681.tsv |
| 596 | lead/dropped611/raw/sets_611.tsv | 597 | 10 | yes | sets_681.tsv |
| 597 | lead/dropped611/raw/sets_611.tsv | 598 | 10 | yes | sets_681.tsv |
| 598 | lead/dropped611/raw/sets_611.tsv | 599 | 10 | yes | sets_681.tsv |
| 599 | lead/dropped611/raw/sets_611.tsv | 600 | 10 | yes | sets_681.tsv |
| 600 | lead/dropped611/raw/sets_611.tsv | 601 | 10 | yes | sets_681.tsv |
| 601 | lead/dropped611/raw/sets_611.tsv | 602 | 10 | yes | sets_681.tsv |
| 602 | lead/dropped611/raw/sets_611.tsv | 603 | 10 | yes | sets_681.tsv |
| 603 | lead/dropped611/raw/sets_611.tsv | 604 | 10 | yes | sets_681.tsv |
| 604 | lead/dropped611/raw/sets_611.tsv | 605 | 10 | yes | sets_681.tsv |
| 605 | lead/dropped611/raw/sets_611.tsv | 606 | 10 | yes | sets_681.tsv |
| 606 | lead/dropped611/raw/sets_611.tsv | 607 | 10 | yes | sets_681.tsv |
| 607 | lead/dropped611/raw/sets_611.tsv | 608 | 10 | yes | sets_681.tsv |
| 608 | lead/dropped611/raw/sets_611.tsv | 609 | 10 | yes | sets_681.tsv |
| 609 | lead/dropped611/raw/sets_611.tsv | 610 | 10 | yes | sets_681.tsv |
| 610 | lead/dropped611/raw/sets_611.tsv | 611 | 10 | yes | sets_681.tsv |
| 611 | lead/dropped611/raw/sets_611.tsv | 612 | 10 | yes | sets_681.tsv |
| 612 | lead/next_re_20261117_r14/R17_R81_T2_EVID/_verdicts.tsv | 1244 | 161 | no | - |
| 613 | lead/next_re_20261117_r14/R17_R84_T1_NARRATIVE/should_exclude.tsv | 1470 | 161 | no | - |
| 614 | lead/next_re_20261117_r14/R17_R88_T1_SEMDEF/tier_final.tsv | 4520 | 161 | no | - |

上表即全部 614 处的逐项 yes/no；下面对两个文件做补充说明。

### 7.1 lead/dropped611/raw/sets_611.tsv（611 处）

- 断裂行号区间：2 到 612，共 611 行，每行 tab 数均为 9（表头 H=2）。
- 每行去掉 tab 后长度均为 10 字节；611 行去 tab 后共有 112 个不同字符串。
- 同目录兄弟文件 lead/dropped611/raw/sets_681.tsv 的第 3 列：611 处全部命中，故这 611 处逐项均为 yes。
- 同目录兄弟文件 lead/dropped611/raw/sets_681_minus_611.tsv 的第 3 列：611 处中有 51 处命中（该文件第 3 列只有 24 个不同值）。命中数按「任一兄弟文件命中即 yes」只计一次，故不影响 yes 计 611。
- 同目录另有 1 个子目录 cont01（内含 3 个 .tsv）、27 个 dis_*.txt、57 个其它文件（.out/.exitcode/.json），按口径它们也是「同目录其它文件」，均参与查找；实际命中来源只有上述两个 .tsv。

### 7.2 三个 1 行断裂文件的逐项结果

| 文件 | 行号 | 该行tab数 | 表头H | 去tab后长度(字节) | 第三步 | 同目录兄弟文件 |
|---|---|---|---|---|---|---|
| lead/next_re_20261117_r14/R17_R81_T2_EVID/_verdicts.tsv | 1244 | 0 | 4 | 见下列 | no | - |
| lead/next_re_20261117_r14/R17_R84_T1_NARRATIVE/should_exclude.tsv | 1470 | 0 | 3 | 见下列 | no | - |
| lead/next_re_20261117_r14/R17_R88_T1_SEMDEF/tier_final.tsv | 4520 | 0 | 4 | 见下列 | no | - |

- lead/next_re_20261117_r14/R17_R81_T2_EVID/_verdicts.tsv 行 1244：去掉 tab 后长度 161 字节，内容为 161 字节的纯文本行（无任何 tab），该行去 tab 后即其自身。
  同目录其它文件：无（该目录只有这一个 .tsv，目录内无其它文件），因此 no。
- lead/next_re_20261117_r14/R17_R84_T1_NARRATIVE/should_exclude.tsv 行 1470：去掉 tab 后长度 161 字节，内容为 161 字节的纯文本行（无任何 tab），该行去 tab 后即其自身。
  同目录其它文件：REPORT.md。这些文件里没有任何一行用 tab 切分后达到 3 列（第 3 列候选值 0 个），因此 no。
- lead/next_re_20261117_r14/R17_R88_T1_SEMDEF/tier_final.tsv 行 4520：去掉 tab 后长度 161 字节，内容为 161 字节的纯文本行（无任何 tab），该行去 tab 后即其自身。
  同目录其它文件：REPORT.md。这些文件里没有任何一行用 tab 切分后达到 3 列（第 3 列候选值 0 个），因此 no。

汇总：第三步 yes 611 处，no 3 处。no 的 3 处全部是那三行无 tab 的 161 字节行。

## 8. 可疑但我未下结论的地方（只记录现象）

1. lead/dropped611/raw/sets_611.tsv：表头写 family/site/callee 三列（H=2），但 611 行数据每行都是 10 个单字节字段（每字段 1 字节），每行 19 字节；去 tab 后得到的 10 字节串，在 611/611 处都等于兄弟文件 sets_681.tsv 的第 3 列值。按本卡口径这 611 行全部算断裂。我不判断这是「列结构变了」还是「同一地址被按字节拆开写」，只报数。同一目录的 sets_681.tsv（682 行）与 sets_681_minus_611.tsv（71 行）H=2 且 0 断裂。
2. 三处 1 行断裂（lead/next_re_20261117_r14/R17_R81_T2_EVID/_verdicts.tsv 行 1244、R17_R84_T1_NARRATIVE/should_exclude.tsv 行 1470、R17_R88_T1_SEMDEF/tier_final.tsv 行 4520）：三行都是文件最后一个物理行，都是 161 字节、0 个 tab、以 DISC_RECHECK discipline= 开头并以 anchors=sha256: 结尾，三个文件的 mtime 都是 Nov 22 17:39。这三个文件的 H 分别是 4、3、4。我在全部 39 个被扫描的 .tsv 里搜索 DISC_RECHECK discipline= 这个前缀，只在这三个文件里命中。是否为写入时把某条记录追加到了表格末尾，我不下结论。
3. 我按字符串完全相等做第三步判定，因此大小写、空白、0X 前缀都算差异；若口径改成忽略大小写，上表命中数可能变化，我未测该变体。
4. 我只判了 tab 数，没有判引号包裹的字段、转义、行内换行；8 个文件含双引号字符，但这些文件里没有断裂行，故对本卡断裂计数无影响（未测引号语义是否规范）。
5. 我未对 .tsv 做任何写操作，未给修复建议：本卡要求如此。断裂行的成因、是否为缺陷，我都没有验证。

## 9. 复现

在仓库根执行：python3 _r77/exec/tsv_exec_r77.py

末尾固定打印 自测项 N，FAIL M。本次运行结果：自测项 19，FAIL 0（N=19 为本脚本内 check 调用数）。脚本退出码 0 表示 FAIL=0。

脚本不读取任何既有脚本，不写任何文件，只在 tempfile 临时目录里造正控/负控/空行/CRLF 四组合成 .tsv。

## 10. 关键计数的独立复算

- awk 复算（-F 制表、NR==1 取 NF-1 为 H、跳过纯空白行）得到：sets_611.tsv 611 处、_verdicts.tsv 1 处、should_exclude.tsv 1 处、tier_final.tsv 1 处，合计 614，其余 35 个文件 0 处，与脚本一致。
- find 复算 .tsv 文件数：跳过前 41 个，R17_LEAD_BASELINE 下 2 个，得 39 个，与脚本一致。
