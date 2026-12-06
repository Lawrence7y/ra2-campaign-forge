# S466-R466-B cardB_summary (HY4-free 门禁现态复测)

## 0 范围与纪律
- 只读分析；未修改 check_disc.py / DISC_RECHECK.tsv / DISC_UNVERIFIABLE.tsv / R14_COMMON.md / 任何门禁常量或四件套。
- 产物仅写 _r466/cardB_summary.md 与 _r466/cardB_evidence.txt；证据全文见后者。
- 一次取证：全部检索/统计/sha256/行数/正反控由单条 python3 命令完成；未启动后台进程。

## 1 门禁现态（实测）
- lead/next_re_20261117_r14/check_disc.py sha256=2f78252f5bef80772be3fa5bad982c7eed12c7aa56fc1f3d203507c41e61bc3a bytes=83720 LF=1907 splitlines=1907
- lead/next_re_20261117_r14/DISC_RECHECK.tsv sha256=31bdf1642bd8d10ed7ae9d310bc88242474f14c5dee39e5f214c8b5d43082314 bytes=10777 LF=32 splitlines=32
- lead/next_re_20261117_r14/DISC_UNVERIFIABLE.tsv sha256=5fc21cfece52f1e44525d9510c4cd2a6a08172c2b134be4686008355c4bf7f61 bytes=3014 LF=13 splitlines=13
- check_disc.py 运行 exit=0；运行前后三文件 sha256 全一致=True。
- 相关 NOTE 行（原样摘录，完整 stdout 见证据）：
  - NOTE  C7c vacuity pre-filter: 27 regex rows tested against empty string, 0 nullable (pinned 0)
  - NOTE  C7d product/expression fingerprint ok: 31 rows, sha256=b07f46981eb34a22
  - NOTE  C7b shape census: bytes==0, exists=0, grep==24, grepcount==3, none=0, rows==4 ; three of six shapes have ZERO rows (exists/bytes=/none are live code with no data behind them -- 31/31 passed MUST NOT be read as all shapes exercised)
  - NOTE  C11b loadable-registry: declared=12 rows, gap(claims-none, can never FAIL)=12 ids=[3, 4, 11, 12, 13, 14, 15, 17, 22, 26, 27, 28]
  - NOTE  C11 frozen-class registry loaded: 12 ids [1, 2, 5, 6, 7, 8, 9, 10, 18, 20, 24, 25] ; sha256=5fc21cfece52f1e4 OK
  - NOTE  C11 col7 machine-check: ok=0 fail=0 frozen-unverifiable=12 claims-none=19
  - NOTE  C12 frozen-anchor live-check: 12 frozen rows, 12 anchors hit
  - NOTE  C12b frozen registry mirrors the live table: 12/12 rows identical on (sec, product, expr)
  - NOTE  C18 vacuity: C17 checked=0, C11 ok=0 pinned (claims-有==frozen==12, claims-none=19) -- zero is STRUCTURAL, not incidental
  - NOTE  C20 three-way ledger path (runner/facts/pointer): all three resolve to '/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/R17_R131_FACTINDEX_V657/FACT_INDEX.tsv' ; C19 pointer state='ok'
  - C7 live-checks passed 31 ; none-skipped 0 ; shape census bytes==0, exists=0, grep==24, grepcount==3, none=0, rows==4
  - C20 three-way ledger path: ok(R17_R131_FACTINDEX_V657)

## 2 五条 R129 障碍 id：原行、正控、反控
| id | section | product | exists | bytes/LF | col7 原文 | expr 首 token | 正控 ok/detail | 反控 ok/detail |
|---|---|---|---|---|---|---|---|---|
| 3 | §2.14 | lead\next_re_20261117_r14\R17_R61_FACTINDEX_V58\anchor_check.txt | True | 911/22 | 无（R129 裁定：自述行时间上不可能，已撤回声称） | grep=池未加载\(未核验\)\s+0 | True / grep hits=1 | 见下 |
| 4 | §2.17 | lead\next_re_20261117_r14\R17_R61_FACTINDEX_V58\anchor_check.txt | True | 911/22 | 无（R129 裁定：自述行时间上不可能，已撤回声称） | grep=节号体例通过\s+15 | True / grep hits=1 | 见下 |
| 22 | §2.28 | lead\next_re_20261117_r14\R17_R84_T1_NARRATIVE\should_exclude.tsv | True | 243982/1469 | 无（R129 裁定：自述行时间上不可能，已撤回声称） | rows=1468 | True / rows=1468 | 见下 |
| 27 | §2.36 | lead\next_re_20261117_r14\R17_R81_T2_EVID\_verdicts.tsv | True | 112550/1243 | 无（R129 裁定：自述行时间上不可能，已撤回声称） | rows=1242 | True / rows=1242 | 见下 |
| 28 | §2.37 | lead\next_re_20261117_r14\R17_R88_T1_SEMDEF\tier_final.tsv | True | 661097/4519 | 无（R129 裁定：自述行时间上不可能，已撤回声称） | rows=4518 | True / rows=4518 | 见下 |
- 正控合计：5/5 ok=True。
- 反控合计：5/5 ok=False（临时目录复制+破坏内容后实跑 run_expr；临时目录已删除）。
- 命中行前 2 条（截断 160 字节）与 col5 产物内自述行计数见 cardB_evidence.txt 第 [2] 节。

## 3 R129 障碍状态表
| id | 四文件内 R129/时间不可能命中数 | col7 是否含 R129 裁定 | C17_PIN | 门禁 exit | 障碍状态 |
|---|---|---|---|---|---|
| 3 | 217 | 是 | 空集(sha=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855) | 0 | 门禁 FAIL 层已失效；摘帽事实层仍受限（见下） |
| 4 | 256 | 是 | 空集(sha=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855) | 0 | 门禁 FAIL 层已失效；摘帽事实层仍受限（见下） |
| 22 | 62 | 是 | 空集(sha=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855) | 0 | 门禁 FAIL 层已失效；摘帽事实层仍受限（见下） |
| 27 | 56 | 是 | 空集(sha=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855) | 0 | 门禁 FAIL 层已失效；摘帽事实层仍受限（见下） |
| 28 | 51 | 是 | 空集(sha=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855) | 0 | 门禁 FAIL 层已失效；摘帽事实层仍受限（见下） |
- 说明：R129 裁定原文把五条从「声称有」降为「无」，C17 输入集因 claims-有==冻结集而恒为空（C18_VACUOUS pin c17_checked=0）；现态 rc=0 不再有五 FAIL。
- 事实层：col5 产物内自述行计数=[0, 0, 0, 0, 0]；有界扫描（files_read=4161，truncated=False）命中 19 条。将 col7 改回「有」会被 C11 R128/C17 重新抓住，故「不可摘帽」障碍在事实层仍成立；门禁层障碍已失效。

## 4 C20 路径归一
- check_disc.py 中 normpath/realpath/inode 相关行共 3 条，逐行见证据第 [5] 节。
- gate 使用 realpath=False，使用 st_ino/inode=False，使用 normpath=True。
- ra2youli/ 父目录为软链 readlink=ra2bench；ra2youli/gamemd.exe 本身 islink=False readlink=- realpath=/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe st_ino=1839973
- ra2bench/ 为真实目录；ra2bench/gamemd.exe 本身 islink=False realpath=/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe st_ino=1839973
- normpath 两路径相等=False；realpath 相等=True；st_ino 相等=True。
- 结论：C20 现态仅 normpath 字符串归一，不使用 realpath/inode；软链与目标在 realpath/inode 层相同但在 C20 判据层不同。盘上存在可自然引用的真实 inode/realpath 值，但门禁代码无对应行；采用它们必须改判据，本卡禁止，故本卡不采用。

## 5 C7 三分支现态
- C7_SHAPE_PIN 钉住 exists=0 / bytes==0 / none=0（代码行见证据第 [6] 节）；本次实测 census=[('grep=', 24), ('grepcount=', 3), ('rows=', 4)]。
- 三条分支均为活代码、钉零：exists 自然真实行=0；bytes= 自然真实行=0；none 自然真实行=0。
- 结论：现态三项计数为 0 且有显式 pin，不是历史「死分支」描述的自然沿用；当前 DISC_RECHECK.tsv 中不存在可引用而不改判据的真实行。

## 6 轮次与收口
- 卡面申请轮次预算：80；本执行者自计 Bash 调用轮次：8（含前序定位/读取、被终止的首次大取证、有界代码失败重试、最终取证、精确 PID 复核、数字修正；re-tool 权威轮次读数：本子代理会话未取得，如实记为未取得。
- OVERTIME：否（按自计轮次远低于 80；权威读数缺失，不出具超时断言）。
- 后台进程：最终取证无后台进程；首次大取证被 harness 移入后台后按精确 PID（3913169/3913170）终止，无孤儿；收口时子进程检查='PID    PPID CMD\n3915128 3914316 ps -o pid,ppid,cmd --ppid 3914316'；临时目录已删除=True。

## 7 区分性结论
1. 五条 R129 障碍 id 在现态门禁下不再产生 FAIL（rc=0，C17_PIN 空集，正反控 5/5）；但它们仍不可自然摘帽为 claims-有：原裁定所依据的时间不可能自述行属于事实层障碍，且 C11/C17/C18 的隐藏依赖把这些行与 claims-none 状态绑定。
2. C20：有真实可观测的 realpath/inode 值，但在 check_disc.py 中无自然真实行可直接引用；引用需改判据，本卡不改。

补充复核（精确 PID 收口后单条命令重算）：
- 卡面指定的四文件实际为 DISC_RECHECK.tsv / DISC_UNVERIFIABLE.tsv / R14_COMMON.md / lead/LEAD_LOCK（此前 glob 误纳 LEAD_LOCK.bak 备份，已剔除）。按 line 含 R129/时间不可能/裁定/撤回 且同时含目标 id/纪律号/discipline= 的口径重算，五条命中数分别为 217/256/62/56/51；DISC_RECHECK.tsv 中五条的 col7 均直接写有「无（R129 裁定：自述行时间上不可能，已撤回声称）」。
- R14_COMMON.md:11138 与 lead/LEAD_LOCK:6439 记录了 R129 原裁定（3/4 在 R61、22 在 R84、27 在 R81、28 在 R88，全声称 R55 ⇒ 5/5 时间不可能；裁定撤回）。
- 软链层级澄清：ra2youli/ 本身是软链（readlink=ra2bench，realpath/st_ino 与 ra2bench/ 相同）；ra2youli/gamemd.exe 与 ra2bench/gamemd.exe 两个文件本身不是软链，但它们经由父目录软链解析到同一 realpath 和同一 inode。
3. C7：三分支计数实测 0/0/0 且有 pin，DISC_RECHECK.tsv 中无自然真实行；不以历史死分支描述代替现态。
