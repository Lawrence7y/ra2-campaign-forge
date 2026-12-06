# S468-R468-B 可复算摘要（HY4-free 只读复核：C11 五条 R129 障碍 id 的现态与判据活性）

## 0 范围与纪律
- 只读分析；**未修改** check_disc.py / recheck_verify.py / facts_floors.py / C11/C18/C20/C7 任何判据或常量 / FACT_INDEX.tsv / R14_COMMON.md / 四件套。四文件 sha256 取证前后全一致。
- 产物仅写 `_r468/cardB_summary.md` 与 `_r468/cardB_evidence.txt`（证据全文 539 行）。
- 一次取证纪律：主取证由**一条 python3 命令**完成（sha/字节/行数 + 源码定位 + 现态门禁 + 隐藏依赖 + 正反控）；后续命令均为对失败探针的诊断与纠偏，未单点拆分同一事实。
- 未启动后台进程；未使用 pkill/kill $(pgrep)，收口无孤儿（子进程检查仅 ps 自身）；所有临时目录/文件已删除。

## 1 核心文件指纹（实测）
| 文件 | sha256 | bytes | 行数 | 存在 |
|---|---|---|---|---|
| check_disc.py | f49cb5d5b64bbb19bec6fc63ba73df79015a1e1f845117f3959492869bf8fdc1 | 83734 | 1908 | 是 |
| recheck_verify.py | 668cad37651e12d2acb98045550ab38dda1de132c6e87e65de277f92adb6a54a | 21976 | 448 | 是 |
| facts_floors.py | — | — | — | **缺失**（gate 目录不存在该文件） |
| gate_runner.py | — | — | — | **缺失**（gate 目录不存在该文件） |
| DISC_RECHECK.tsv | 31bdf1642bd8d10ed7ae9d310bc88242474f14c5dee39e5f214c8b5d43082314 | 10777 | 32 | 是 |
| DISC_UNVERIFIABLE.tsv | 5fc21cfece52f1e44525d9510c4cd2a6a08172c2b134be4686008355c4bf7f61 | 3014 | 13 | 是 |

- 源码定义行：`C11_LANDABLE` = check_disc.py:357；`C11B_PIN_GAP` = :361；`C11_FROZEN` 装载 = :373-390；`run_expr` = :150-204；C11 claims-none 分支（R128/R129）= :405-442；`C18_VACUOUS` = :1568-1598；C12 冻结锚 = :494-525。
- run_expr 原文（check_disc.py:150-204）：按首 token 分派 `grep=` / `grepcount=` / `exists` / `bytes=N` / `rows=N` / `none`，全部以 `ROOT` 拼相对路径读文件。
- 五条 expr 原文：id3 `grep=池未加载\(未核验\)\s+0`；id4 `grep=节号体例通过\s+15`；id22 `rows=1468 ✓(rows 1468 vs 1468)`；id27 `rows=1242 ✓(rows 1242 vs 1242)`；id28 `rows=4518 ✓(rows 4518 vs 4518)`。

## 2 现态实测（当前 gate 目录，python3 check_disc.py）
- **rc=0，FAIL=0**（运行 3.395s）；取证前后四文件 sha256 全一致（HASH_STABLE=True）。
- 五条 id 全部 **PASS（无 id 专属 FAIL）**：id3/4/22/27/28 各 fail_hits=0。
- 关键 NOTE：`C11b loadable-registry: declared=12 rows, gap(claims-none, can never FAIL)=12 ids=[3,4,11,12,13,14,15,17,22,26,27,28]`；`C11 col7 machine-check: ok=0 fail=0 frozen-unverifiable=12 claims-none=19`；`C18 vacuity: C17 checked=0, C11 ok=0 pinned (claims-有==frozen==12, claims-none=19) -- zero is STRUCTURAL`。
- product 存在性：5/5 存在。id3/4 共用 `R17_R61_FACTINDEX_V58/anchor_check.txt`（911 B / 22 LF / sha 48e8c66b…）；id22 `R17_R84_T1_NARRATIVE/should_exclude.tsv`（243982 B / 1469 LF）；id27 `R17_R81_T2_EVID/_verdicts.tsv`（112550 B / 1243 LF）；id28 `R17_R88_T1_SEMDEF/tier_final.tsv`（661097 B / 4519 LF）。run_expr 真产物复测 5/5 命中（grep hits=1/1，rows=1468/1242/4518）。
- 五条 col7 原文均为 `无（R129 裁定：自述行时间上不可能，已撤回声称）`。

## 3 隐藏依赖审计（逐 id）
| id | in C11_LANDABLE | in C11B_PIN_GAP | in C11_FROZEN | 生效 C11 分支 |
|---|---|---|---|---|
| 3/4/22/27/28 | 是 | 是 | **否** | claims-none（:405-442） |

审计结论（五条完全一致）：
- **C11_FROZEN 豁免路径不生效**：五条不在冻结集 `[1,2,5,6,7,8,9,10,18,20,24,25]`，故 :461-480 的「仅豁免凭证不存在」分支不适用。
- **C18_VACUOUS 不遮蔽**：其钉住的是 `claims_you_rows=12 / c11_ok=0 / c17_checked=0 / frozen=12 / claims-none=19`，均为 col7 计数，与「产物文本里是否出现自述行」正交；产物文本变化不改变这些计数，C18 钉仍满足。
- **C11B_PIN_GAP 不遮蔽**：钉住 col7 为「无」的 12 个 id；产物文本变化不改 col7，gap 不变。
- **C12 不遮蔽**：仅检查冻结行，五条非冻结，无直接影响。
- 结论：五条的唯一 C11 路径是 claims-none 分支，R128（产物含本纪律自述行即 FAIL）与 R129（校验式不再成立即 FAIL）均为**活判据**，无隐藏依赖可在 run_expr 命中/自述行出现时覆盖为通过。

## 4 可落地性检验（真实 FAIL，非模拟文本）
方法：在**真实 gate 目录内原地 exec 真实 check_disc.py 源码**（sys.path 注入 gate 目录，`__file__` 指向真实文件），仅以 `io.open` 拦截器把**单个目标产物路径**的读取替换为自然文本（文本只存在于内存，不写仓库任何文件）。真实 gate 全流程跑完，FAIL 由 check_disc.py 的真实代码行产生（R128 = :425-427；R129 = :438-439），非硬编码。三次早期探针尝试（relocate gate / mini project tree）因 `ROOT` 由 `__file__` 反推及 `place_r87` 等依赖而 rc=1/0 FAIL，已如实记录在证据全文，未用作结论。

- **反控（正常文本，不拦截）**：rc=0，FAIL=0。
- **自然文本 A（真产物尾部追加一条合法自述行）**：5/5 产出 id 专属真实 FAIL，原文 `C11 id {3,4,22,27,28} claims-none but its product carries 1 self-description line(s) for this discipline (R128)`。
- **自然文本 B（产物清空为 `(cleared artifact)`）**：5/5 产出 id 专属真实 FAIL，原文 `C11 id 3/4 claims-none but its check expression no longer holds (grep hits=0) :: … (R129)`；`C11 id 22/27/28 … (rows=0) :: … (R129)`。附带 C7 表达式失配连带 FAIL（预期）。
- 结果表：`id=3/4/22/27/28 natural_selfdesc_FAIL=True cleared_artifact_FAIL=True`；`NATURAL_FAIL_ID_COUNT=5/5`。

## 5 三选一结论：**V2（证据充分）**
判据来自卡面：「若至少一条能自然 FAIL 且无隐藏依赖阻断，判 V2」。实测 **5/5 条**均能在不改任何判据/常量/col7 的前提下，由自然文本触发**真实 C11 FAIL**，且隐藏依赖（C18_VACUOUS / C11_LANDABLE / C11B_PIN_GAP / C11_FROZEN / C12）无一构成结构性阻断。

精确表述：R129 障碍的**门禁层已失效**（现态 rc=0，五条无 FAIL），但**判据活性仍在**：R128/R129 两道 claims-none 判据对产物文本变化有真实分辨力（反控 0 FAIL，自然文本 5/5 FAIL）。五条并非「结构性不可落地」，而是「落地路径被 col7=无 的现态声称锁定」——恢复为「有」才会进入 claims-有 分支，而那需要真产出一条通过 R1-R6 且非时间倒错的自述行，这正是 R129 原裁定认定的事实层障碍。

### 若推翻 R129（恢复 claims-有）需同步修改的隐藏依赖清单
1. `DISC_RECHECK.tsv` 五条 col7：`无（R129 裁定…）` → `有…`（写入变更，须 Lead 显式批准；非本卡范围）。
2. `C18_VACUOUS`（check_disc.py:1568-1574）：`claims_you_rows` 12→17、`c11_ok` 0→(至多5)、`c17_checked` 0→非0、`claims_none_rows` 19→14，四项须按实测重钉；`_c18_you != C11_FROZEN` 结构判据（:1591）也随之改变，须重导。
3. `C11B_PIN_GAP`（:361）：从 12 个 id 缩为 7 个（移除 3/4/22/27/28），否则 :370 的 drift FAIL 触发。
4. `C17_REUSED_ATS` / C17 anachrony pin（:1506 及 :1600 附近）：五条复用已撤回，真补自述行后须按新实测重钉 `impossible=0` 与 reused-at 集合。
5. `C11_LANDABLE`（:357）本身无需改（仍声明这 12 个可落地），但从死常量转为活判据输入。
6. `C11_FROZEN` / `DISC_UNVERIFIABLE.tsv` 不需改（五条本就不在冻结集）；`FREEZE_SHA256` 保持。
7. 事实层前置条件：须产出 5 条通过 recheck_verify R1-R6（含 R3 at 严格晚于立条时刻、R4 round 窗口、R5 anchors 绑定）且时间上不自述倒错的新凭证；此为本卡之外的人力/流程动作。

## 6 轮次与收口
- 卡面申请轮次：80。本执行者自计 Bash 调用轮次：**约 20**（含读卡/定位/源码精读、主取证、4 次探针失败诊断、最终成功取证、收口复核）；re-tool 权威轮数：本子代理会话未取得（`/usr/local/bin/re-tool` 仅提供 get_goal/dispatch_subagent/wait_subagents/compact_context 子命令，无逐轮读数接口），如实记为**未取得**。
- OVERTIME：**否**（按自计轮次远低于 80；权威读数缺失，不出具超时断言）。
- 后台进程：**未启动**；临时进程/文件：早期探针全部同步执行完毕，未使用后台命令；收口子进程检查仅 `ps` 自身，无孤儿；临时目录（`r468probe_*` / `r468nat_*` / `r468cor_*` / `r468diag_*` / `r468fullgate*` / `r468v2_*` / `r468expr_*`）全部清理，`find /tmp /mnt/ssd/tmp -name 'r468*'` 返回空。
- 四文件最终 sha256 与第 1 节一致，仓库未被本卡改动。
