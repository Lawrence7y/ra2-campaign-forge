# S420-R420-B EVIDENCE — C16_FLOORS 重钉全量 floor 与门禁一致性独立复算

- 角色：executor / hy4 / `work/cn:hy4flash-free`
- 实际轮次：TBD（主会话回填）
- 耗时：TBD（主会话回填）
- 是否 OVERTIME：TBD（主会话回填）
- 取证方式：两条 `python3` 批处理命令（首条一次完成全部检索/统计/sha256/行数/门禁只读运行并落盘；第二条针对首轮暴露的重复节歧义做补充复算与**内存内**反事实门禁模拟）。未修改任何业务/门禁/台账/四件套文件。
- 产物目录：`/home/t628/projects/ra2-campaign-forge/_r420/S420-R420-B/`

## 0. 来源与门禁常量

- `check_disc.py` 当前：`78648` 字节，sha256 `5bec8916326bc873dec3afdbec02ccc769294ba1585a137691964ca8ff62e153`
- 脚本内无写盘副作用（`open(...,'w')` / `.write(` / `os.remove` / `shutil.` / `subprocess` 命中数均为 0），只读运行安全。
- 门禁 C10（check_disc.py:336-350）文档与实现一致："不用字节数（每改一次脚本就要刷新，是忙碌功陷阱）；用版本标记 = 真自检"，只比对 `DISC_RECHECK.tsv` 第 21 行的 `GATE_VER` 标记（`R166`），**不登记字节数或 sha**。

## 1. 当前 C16_FLOORS

- 条目数：**403**（id 7..415）
- 规范化串（逐 `%d:%d`，按 id 排序，`\n` 连接）sha256：`73e67ae6616d9bb864081268b8227342316a7a84f1da7ce9cfb50fca6291b56d`
- `C16_FLOORS_SHA256` 常量：`73e67ae6616d9bb864081268b8227342316a7a84f1da7ce9cfb50fca6291b56d`
- MATCH 判定：**MATCH=True**
- 348：表 `13708` vs 正文 `13706`，差 **+2** 字节
- 350：表 `12676` vs 正文 `12664`，差 **+12** 字节

## 2. 正文复算（与 check_disc.py:1081-1097 同口径）

- 正则 `^##\s+2\.(\d+)\b`，逐 `\n` 分节，`len('\n'.join(body).encode('utf-8'))`。
- 正文标题行数：694；唯一节号 693；节号 **474 出现两次**（第 20955、21097 行，两次正文实际字节数分别 **1301** 与 **1302**）；缩进伪标题 `  ## 2.582`（第 21402 行）被正则正确排除，582 确实缺失。
- 缺失节号（7..706 内）：`[194, 195, 274, 275, 276, 277, 582]`（共 7 个）；表内键全部在正文存在（table-not-body = 0）。
- 表内 403 键的 floor 与正文实测比较：**347 项不一致**（包括 348/350），只有 56 项恰好相等。
- 表外节号：**290** 个，id 416..706（连续除 582 外；416..693 区间内见表下）。
- 416..693 Coverage（闭区间 278 个整数）：正文存在 **277**，缺失 **1**（仅 **582**）。
- 582：不在正文（只有缩进伪标题 `  ## 2.582`，按门禁算法视为不存在）、不在表中、无 floor ⇒ 按门禁同口径**无法取得 floor**，不发明数值。

### 两套拟议重钉口径（因 474 重复）

- **口径 A「lastwin」**：按门禁 `_c16_b` 的 `dict` 覆盖结果，474 → 1302（后出现的窗口胜出）。
  - 拟议表条目数 **693**（表内重钉 403 + 表外新增 290），348=13706，350=12664，474=1302。
  - 拟议规范化串 sha256：`45e9f98adcd23179a9a3949264d8232d6a344117669446c1b7ad4e42408a06d3`
  - 内存反事实门禁模拟：**FAIL 1** — `C16 section(s) hollowed out: [(474, 1301, 1302)]`，因为同 id 第一个窗口仍按 1302 下界判定（min margin -1）。**不能直接采用**。
- **口径 B「minwin」（安全口径）**：474 取两次窗口的最小值 **1301**（保证每个同 id 窗口都 ≥ floor）。
  - 拟议表条目数 **693**，348=13706，350=12664，474=1301。
  - 拟议规范化串 sha256：`bfac7c2896484b0858e9a12cd46cbc901b0d4cd425db476c9faf7f77017b97cd`
  - 内存反事实门禁模拟：**FAIL 0**；C16d OK、C16 per-section 694 measured / pinned 693 / hollow 0 / missing 0 / unpinned 0 / min margin 0；C19/C20 全 ok。
  - 两口径仅 474 一项不同；该选择是真实歧义点，必须由主会话显式裁决（建议采用 minwin，否则重钉后门禁仍 FAIL）。

## 3. 反事实模拟（不写盘，纯内存构造＋exec）

- 整体替换表文本（首轮 lastwin 与补算 minwin 行数均为 693 条），并替换 `C16_FLOORS_SHA256` 常量行：
  - 两口径拟议文件字节数均为 **83008**（当前 78648，差值 **+4360**）。
  - lastwin 拟议文件 sha256：`b54e5c4b8f72ad764f4ba393d7cf87b2bcec0c5c8eb58ea40eab1411e0111ad6`
  - minwin 拟议文件 sha256：`74995194884b369001882cf51ba00e485d3e1cdef305475e2f3d6326f73cc0b7`
- `DISC_RECHECK.tsv` 中「门自身/check_disc/当前字节数/sha」的命中：
  - 第 21 行（纪律 20，产物路径 `lead\next_re_20261117_r14\check_disc.py`，校验式 `grep=(?m)^GATE_VER = 'R166'`）：登记的是 **GATE_VER 版本标记**，**不是字节数**。当前字节数 78648 与拟议字节数 83008 均不与该行的任何字段直接比对；现行 C10 判定不因字节数变化而 FAIL，故**无需为 C10 同步该行**（若要记账留痕，可在该行备注追加新字节数/sha，但不影响门禁）。
  - 全库搜索到 `_r295/round20/lead/audit_recompute.py` 的 V11 检查硬编码了当前 sha `5bec8916326bc873dec3afdbec02ccc769294ba1585a137691964ca8ff62e153`；该文件在 `lead/next_re_20261117_r14` 之外，本轮任务边界不改；主会话若重钉需知悉该下游审计会失效（与 C10 无关，仅提示）。
  - `DISC_RECHECK.tsv` 全表 33 行、7 列，无其它 check_disc.py 登记行。

## 4. GATE BEFORE（只读运行当前门禁一次）

- 命令：`cd .../lead/next_re_20261117_r14 && python3 check_disc.py`（capture stdout/stderr，未写业务文件）
- exit code = **1**；完整 stdout/stderr 已落 `gate_before.txt`（3103 字节）。
- FAIL 共 4 行（其中 2 个实质 FAIL、1 个 NOTE 含 "FAIL" 字样、1 个退出汇总）：
  - `C16 section(s) hollowed out: [(348, 13706, 13708), (350, 12664, 12676)]` — 即开局问题的 +2/+12
  - `C16b unpinned sections 290 > 2 (ids [416, 417, 418, ...])` — 表外 290 节超限
  - `C11b loadable-registry... gap(claims-none)` 为 NOTE，不是 FAIL
  - `[exit 1] 2 FAIL` 为汇总行
- C16d pin 状态：`NOTE C16d floor-table pin: 73e67ae6616d9bb8 (OK)`（当前表未篡改）
- C19：`ok(54ba09d8/571709/R17_R131_FACTINDEX_V657)`，facts_floors 三项 agree
- C20：`ok(R17_R131_FACTINDEX_V657)`，runner/facts/pointer 三路路径一致
- 重钉只改 `C16_FLOORS` 表与常量，代码路径仅 C16/C16b/C16c/C16d 引用该表；两次反事实模拟中 C19/C20 状态均与 before 完全一致 ⇒ 不触碰 C19/C20。

## 5. 正反控（同命令输出）

- 正控：按门禁同算法重算当前表规范化 sha 与常量一致 ⇒ **MATCH=True**
- 反控：id `999999` → `in_table=False`，floor 查询 **NOT_FOUND**，不发明 floor（满足"任何 floor 缺失必须 NOT_FOUND"）
- 口径敏感性反控（错用 CRLF join）：348=13776 / 350=12689（正确 13706 / 12664）⇒ 差值暴露，口径错误会被抓住
- strip 正文行反控：348=13706 / 350=12664（与正确值一致）⇒ 本例 strip 不改变结果，说明真正的口径敏感点在 `\r\n` join 与缩进标题正则，而非首尾空白
- 重复节歧义反控：`lastwin`(474=1302) 门禁仍 FAIL 1；`minwin`(474=1301) 门禁 FAIL 0，sha 不同 ⇒ 该节不能静默取"任一值"

## 6. H1/H2/H3 结论

- **H1（是否具备无歧义机械重钉条件）：NOT_READY（有界歧义，可机械裁决）**
  - 可机械复算部分：403 个表内键的正文 floor 全部可取得；290 个表外节号（416..706 除 582）全部可按同一 regex 与字节算法取得；348/350 差值唯一；拟议 sha 在给定 474 取值后一次确定。
  - 歧义节号：**474**（重复标题，两个窗口字节数 1301/1302）。582 不是歧义而是**真缺失**（缩进伪标题，两种口径均不设 floor），无需预估。
  - 必须显式裁决：474 取 `minwin=1301` 则拟议 sha `bfac7c2896484b0858e9a12cd46cbc901b0d4cd425db476c9faf7f77017b97cd`，内存模拟 FAIL 0；取 `lastwin=1302` 则 sha `45e9f98adcd23179a9a3949264d8232d6a344117669446c1b7ad4e42408a06d3`，模拟仍 FAIL 1 ⇒ **禁止直接采用 lastwin**。
- **H2（主会话按写入纪律需执行的步骤）**：
  1. 先确认/裁决 474 采用 **minwin=1301**（推荐）；若另有权威口径，必须记录理由并重算 sha。
  2. 写前对 `check_disc.py` 做 `.bak` 备份（用户全局纪律）。
  3. 以本目录内存模拟所用的完整新表（693 条：403 重钉 + 290 新增，348=13706 / 350=12664 / 474=1301）整体替换 `check_disc.py:664-1066` 的旧表文本。
  4. 将 `C16_FLOORS_SHA256` 常量替换为本报告 §2 口径 B 的 sha。
  5. 重跑门禁，确认 C16d OK、C16/C16b/C16c 不再 FAIL、C19/C20 状态不变（参考 `gate_sim_minwin.txt`）。
  6. 是否需要同步 `DISC_RECHECK.tsv`：按现行 C10 **不需要**（版本标记自检）；如作为账外留痕可追加备注，但不得改 GATE_VER。
  7. 告知下游 `_r295/round20/lead/audit_recompute.py` 的 V11 硬编码 sha 会因重钉失效（超出本卡写入边界，仅提示）。
- **H3（写入禁令）**：本子代理**未修改** `check_disc.py` / `R14_COMMON.md` / `DISC_RECHECK.tsv` / `R14_COMMON` 四件套 / `STATUS_BOARD` / `LEDGER` / `BOARD_ARCHIVE` / 任何其他文件；仅在 `_r420/S420-R420-B/` 下写入 `EVIDENCE.md`、`gate_before.txt`、`gate_sim_lastwin.txt`、`gate_sim_minwin.txt`。

## 附：产物文件

- `EVIDENCE.md`（本文件）
- `gate_before.txt`：当前门禁完整 stdout/stderr + exit code（3103 字节）
- `gate_sim_lastwin.txt`：内存模拟 lastwin 拟议文本门禁输出（FAIL 1）
- `gate_sim_minwin.txt`：内存模拟 minwin 拟议文本门禁输出（FAIL 0，推荐口径）
