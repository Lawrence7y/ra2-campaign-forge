# R293Z 卡 B 取证报告：C20 realpath/inode 一致性与 R128/R129 自然触发

日期：2026-12-03
工作目录：/home/t628/projects/ra2-campaign-forge
门禁脚本：lead/next_re_20261117_r14/check_disc.py
方法：只读静态分析 + 临时副本门禁实跑；未修改仓库内任何门禁源文件或四件套；未启动 gamemd.exe。
复现脚本：_r293/r293z/cardB/cardB_probe.py（一次运行输出全部证据、统计、正反控与 sha256）
原始结果：_r293/r293z/cardB/tmp/probe_results.json

## 1. 门禁元数据（必做 1）

- gate_sha256 = 2aa53930f5d1ca9dec8838ec29de6a232bdc5e65f544000cb40ae90db5276019
- gate_bytes = 78293
- split('\n') 行数 = 1543；末行为空串，有效源码行 = 1542
- GATE_VER = 'R166'（check_disc.py:33）

## 2. C20 相关行（必做 1）

C20 实现区间为 check_disc.py:1385..1517。全部含 C20/_c20 的行号与原文片段（摘自 probe_results.json.static.c20_lines，共 41 行）：

- 1302: # R182（采纳审计 #435 的 B3）：C20 需要区分「指针坏了」与「C19 根本没跑到」。
- 1385: # ---- C20 [R182 新增] 三方路径一致性：gate_runner / facts_floors / 指针必须指同一份台账 ----
- 1392: # 且无任何 C20 条目 ⇒ 现状是「三份常量各写各的、无人守同一性」，不是「已有人守」。
- 1409: # **边界（R182 改诚实，替代 v1 那句「由 D0 与 C19 负责」）**：C20 只证三处指向同一绝对路径。
- 1414: # 建一个更高版本号的目录（复制现版台账）但不改任何指针 ⇒ check_disc exit 0、C19 与 C20 均报 ok、零告警），
- 1415: # 登记为未取得项，**不以 C20 的绿色代表已覆盖**。
- 1416: C20_GR = os.path.join(ROOT, '_r161', 'gate_runner.py')
- 1417: C20_VDIR_RE = r'R17_R\d+_FACTINDEX_V\d+'
- 1419: def _c20_ast_ledger(txt):
- 1440: def _c20_vdir_literals(txt):
- 1448: and re.fullmatch(C20_VDIR_RE, a.value):
- 1452: def _c20_imports_same(txt):
- 1457: _c20 = 'not-run'
- 1458: if not os.path.exists(C20_GR):
- 1459..1461: fails.append('C20 gate_runner.py missing: ...')
- 1463: _c20_txt = io.open(C20_GR, encoding='utf-8', newline='').read()
- 1464: _c20_ff = _c19_eval_expect_cur(C19_FACTS) if os.path.exists(C19_FACTS) else None
- 1465: _c20_ptr = _c19_abs
- 1466: _c20_same_src = _c20_imports_same(_c20_txt)
- 1468..1469: _c20_pair = _c20_ast_ledger(_c20_txt) / _c20_vdirs = _c20_vdir_literals(_c20_txt)
- 1473..1475: if _c20_ast_err is not None: fails.append('C20 gate_runner.py unparseable ...')
- 1476..1479: elif _c20_same_src and _c20_ff is not None: → 同源导入分支，notes.append('C20 gate_runner LEDGER is imported from facts_floors ...')
- 1480..1484: elif _c20_pair is None: → fails.append('C20 cannot resolve LEDGER in gate_runner.py ...')
- 1486: _c20_gr = os.path.join(R14, _c20_pair[0], _c20_pair[1])
- 1487..1490: if len(_c20_vdirs) != 1: → fails.append('C20 gate_runner.py carries %d distinct ledger version literals ...')
- 1494..1495: if _c20_ff is None: fails.append('C20 cannot resolve EXPECT_CUR in facts_floors.py')
- 1496..1499: elif os.path.normpath(_c20_gr) != os.path.normpath(_c20_ff): → fails.append('C20 gate_runner.LEDGER=... vs facts_floors.EXPECT_CUR=...')
- 1500..1503: if _c20_ptr is None: → fails.append('C20 pointer not usable (C19 pointer state=...)')
- 1504..1507: elif os.path.normpath(_c20_gr) != os.path.normpath(_c20_ptr): → fails.append('C20 gate_runner.LEDGER=... vs pointer=...')
- 1508..1511: if _c19 != 'not-run' and not _c19.startswith('ok('): → fails.append('C20 cannot certify the three-way link while C19 is ...')
- 1512..1517: if not [x for x in fails if x.startswith('C20')]: → _c20 = 'ok(...)' 或 _c20 = 'FAIL'
- 1534: print('C20 three-way ledger path: %s' % _c20)

### 2a. realpath 与 inode 比较是否存在（区分判据一）

对 check_disc.py 全文逐行统计（probe_results.json.static）：

- realpath 出现次数 = 0
- st_ino 出现次数 = 0
- os.stat 出现次数 = 0
- 路径相关 API 实际出现：os.path.abspath（26、32 行，仅定位 ROOT/SELF）、os.path.normpath（1361、1496、1504 行，字符串规范化后比较）

结论：**C20 不是 realpath+inode 双校验，两者都不存在，也没有任一参与 FAIL 判定**。C20 的 FAIL 判据是三组字符串/AST 字面量一致性：
1. gate_runner.LEDGER 的 AST 解析路径（1419..1438、1486）；
2. facts_floors.EXPECT_CUR 的解析路径（1464，经 1272..1299 的词法解析）；
3. 指针 FACT_INDEX_CURRENT.md 的「相对路径」字段解析出的 _c19_abs（1465、1324..1325）。
比较方式为 os.path.normpath(...) 字符串相等（1496、1504），加上 gate_runner 内版本目录字面量集合大小 == 1（1440..1450、1487）。

### 2b. 能否用「先写目录后改指针」升版顺序绕过

能，且是脚本自身登记的已知盲区。check_disc.py:1409..1415 原文明确承认：C20 只证三处指向同一绝对路径，不证「那份是否当前版」；反向枚举版本目录族的三份源码对 os.listdir 调用次数实测为 0；建一个更高版本号的目录（复制现版台账）但不改任何指针 ⇒ check_disc exit 0、C19 与 C20 均报 ok、零告警。登记为未取得项。
物理机制：三个常量都指向 V654（gate_runner.py:51、facts_floors.py:46、指针第三行的相对路径），若新建 V655 目录并复制台账但不改这三个常量，三者仍一致 ⇒ 全绿。由于无 realpath/inode 校验，只要三者字符串一致，指向哪个 inode 的台账都不被察觉。

## 3. 仍可 FAIL 的检查 id 与行号（必做 1）

fails.append 共 79 处（probe_results.json.static.fails_append_lines，行号见该列表）。按卡片要求分为 frozen 与 claims-none 两类计数：

### 3a. frozen 类（12 行，DISC_UNVERIFIABLE.tsv 登记，check_disc.py:373..390 加载）
- id = 1, 2, 5, 6, 7, 8, 9, 10, 18, 20, 24, 25（来自现态门禁 NOTE：C11 frozen-class registry loaded: 12 ids）
- 相关 FAIL 分支：
  - C11 r457..460：frozen-class 产物携带 PASSING 自述行 ⇒ FAIL（R87-T2）
  - C11 r477..480：frozen 行 verify 失败理由不是「凭证行不存在」⇒ FAIL（R135）
  - C12 r507..524：frozen 行 cols!=8 / 非 claims-有 / 空 product/expr / anchor 不命中 / reason 空 / 时间戳非 ISO8601 ⇒ FAIL
  - C12b r559..562：frozen registry 非 live 表的忠实副本 ⇒ FAIL
  - C11 r383：frozen registry sha256 被篡改 ⇒ FAIL
- 说明：frozen 语义是「结构上不可能自产出凭证行」，默认不 FAIL（声明性豁免）；但上述 5 类分支仍可 FAIL。

### 3b. claims-none 类（19 行，现态门禁 NOTE：C11 claims-none=19）
- id = 3, 4, 11, 12, 13, 14, 15, 16, 17, 19, 21, 22, 23, 26, 27, 28, 31, 32, 33（从 TSV col7 以「无」开头得 19 行）
- 可 FAIL 分支（R128/R129 两道口子）：
  - C11 r423..428（R128）：claims-none 行产物含本纪律自述行 ⇒ FAIL
  - C11 r436..440（R129）：claims-none 行校验式真跑不通过 ⇒ FAIL
- 另：C11b r370..372（12 个 loadable gap id 漂移 ⇒ FAIL），该 12 id 与 claims-none 重叠（3,4,11,12,13,14,15,17,22,26,27,28），是「声明不补」的可核缺口。

### 3c. 其余非 frozen、非 claims-none 的通用 FAIL 分支（不针对特定 id，但会点名 id）
- C1/C1b/C2（60/63/67/70）：TSV 缺行、含 CR、行数/编号不匹配
- C3/C4/C9（80/83/85/90/92/99/101）：列数、col7 取值、col5/col6 占位
- C6/C6map（131/136/142）：命名空间引用超阈/映射缺失/不覆盖
- C7/C7c/C7d/C7b（214/248/277/313/319）：校验式失配、空串可命中、指纹漂移、形态普查漂移
- C8（334）：节号不存在
- C10（343/345/350）：门自检 GATE_VER 不一致/未登记
- C13/C14（588/591/618）：节号不对应、自由文本指纹漂移
- C15/C16/C16b/C16c/C16d（637/641/645/648/1077/1089/1094/1106/1110）：内容下界、逐节下界、表外节数上限
- C16b 现态唯一 FAIL：unpinned 9>2（ids 391..398，见第 4 节）
- C17a/C17b/C18（1176/1180/1184/1189/1216/1226）：自述行时间不可能性、空转漂移
- C19（1308..1372）：指针缺失/字段不可解析/路径不存在/sha/字节/目录/ EXPECT_CUR 不一致
- C20（1459..1511）：第 2 节所列全部分支

## 4. 现态门禁运行（必做 2）

命令：python3 lead/next_re_20261117_r14/check_disc.py（只读运行，不改任何文件）

- exit code = 1
- FAIL 行数 = 1
- 唯一 FAIL 原文：FAIL  C16b unpinned sections 9 > 2 (ids [391, 392, 393, 394, 395, 396, 397, 398]): new sections must be pinned into C16_FLOORS deliberately, otherwise each new section silently acquires a permanent no-check ticket (same shape as claims-none)
- 与上一轮 EVIDENCE_R293Y 对比：上一轮记「unpinned 8>2，ids 391..398（8 个）」；现态实测为 **9>2**（FAIL 文本列 8 个 id 是 repr 截断 [:8]），NOTE 行 unpinned 9 为准。结论：**exit 1 且唯一 FAIL 仍是 C16b，与上一轮「仅 C16b」一致；数量 8→9 属现态 drift，R137 的 5 FAIL 已过期**。

现态关键 NOTE（原文摘录）：
- C11 col7 machine-check: ok=0 fail=0 frozen-unverifiable=12 claims-none=19
- C11b loadable-registry: declared=12 rows, gap(claims-none, can never FAIL)=12 ids=[3, 4, 11, 12, 13, 14, 15, 17, 22, 26, 27, 28]
- C19 fact-layer link (pointer-driven): 'lead/next_re_20261117_r14/R17_R131_FACTINDEX_V654/FACT_INDEX.tsv' sha 116dc637 bytes 566686 ...
- C20 three-way ledger path: ok(R17_R131_FACTINDEX_V654)

## 5. C20 正反控（必做 3）

全部在 _r293/r293z/cardB/tmp/ 的镜像副本上跑，未改仓库源文件。门禁脚本没有 C20 单独入口，故用整门 exit 与 FAIL 行差异判断。

### 正控 A：真实路径原样（LIVE_ORIGINAL）
- exit 1，FAIL 仅 C16b（1 行），C20 note = ok(R17_R131_FACTINDEX_V654)，C20 FAIL = 0 行。

### 正控 B：硬链接镜像（MIRROR_HARDLINK_CONTROL）
- 用 os.link 镜像全部输入到 tmp 副本，inode 与原文件相同。
- exit 1，FAIL 仅 C16b（1 行），C20 note = ok，C20 FAIL = 0 行。

### 反控 C1：改 gate_runner.LEDGER 指向 V653（TRIGGER_LEDGER_MISMATCH）
- 副本内把 LEDGER = os.path.join(TIER, 'R17_R131_FACTINDEX_V654', ...) 改为 V653（已先 detach 硬链接，不动源文件）。
- exit 1，FAIL 3 行：C16b + 2 条 C20：
  1. C20 gate_runner.LEDGER='<tmp>/.../V653/FACT_INDEX.tsv' vs facts_floors.EXPECT_CUR='<tmp>/.../V654/FACT_INDEX.tsv' (the runner feeds gate 2 a different file than gate 2 checks by default)
  2. C20 gate_runner.LEDGER='<tmp>/.../V653/FACT_INDEX.tsv' vs pointer='<tmp>/.../V654/FACT_INDEX.tsv' (the runner drives both gates against a version the pointer no longer declares)
- 结论：C20 对三处路径不一致有分辨力。

### 反控 C2：gate_runner.py 换成符号链接（CONTROL_SYMLINK_GATE_RUNNER）
- 副本内把 gate_runner.py 改名为 .alt，再建 symlink gate_runner.py -> .alt（内容相同，路径 inode 不同）。
- lstat inode：symlink = 2761854，alt = 2132489，**differs = True**；stat 跟随链接得到 2132489（等于 alt）。
- exit 1，FAIL 仅 C16b（1 行），C20 note = ok，C20 FAIL = 0 行。
- 结论：**符号链接/硬链接改变 inode 关系不改变 C20 结果**。脚本不读 realpath、不读 inode，故 C20 无法感知这类绕过。

### 反控 C3：制造第二份版本目录字面量（TRIGGER_SECOND_LEDGER_LITERAL）
- 副本内在 gate_runner.py 追加 LEDGER2 = os.path.join(TIER, 'R17_R131_FACTINDEX_V653', 'FACT_INDEX.tsv')。
- exit 1，FAIL 2 行：C16b + C20：C20 gate_runner.py carries 2 distinct ledger version literals ['R17_R131_FACTINDEX_V653', 'R17_R131_FACTINDEX_V654'] (expected exactly 1; a second copy is a constant that can drift silently)
- 结论：C20 对同一文件内出现两个版本字面量有分辨力。

## 6. R128/R129 自然触发（必做 4）

两道口子的静态定位（check_disc.py 原文）：
- R128（r405..428）：if not later.startswith('有'): 分支内，_p_none = os.path.join(ROOT, r[4].strip().replace('\\', '/')) → 读产物逐行找 DISC_RECHECK  前缀且 discipline=<id> 匹配 → _hits_none > 0 ⇒ fails.append('C11 id %s claims-none but its product carries %d self-description line(s) for this discipline (R128)')
- R129（r429..440）：同一分支内，_e_none = r[5].strip()，若非空非 none ⇒ run_expr(r[4].strip(), _e_none)，_ok_none is not True ⇒ fails.append('C11 id %s claims-none but its check expression no longer holds (%s) :: %s (R129)')
- 自然触发条件：只通过文件系统操作（增删文件、改内容）使上述条件成立，不改脚本。

### 实验 R128（TRIGGER_R128_SELF_DESC，副本内 id31）
- 操作：向 _r94/falsify_r94.py（claims-none id31 产物）追加一行 DISC_RECHECK discipline=31 round=R999 at=2099-01-01T00:00:00+00:00 anchors=sha256:<64个0> conclusion=PASS。
- exit 1，FAIL 3 行：
  1. FAIL  C11 id 31 claims-none but its product carries 1 self-description line(s) for this discipline (R128)
  2. C16b（现态基线）
  3. FAIL  C18 vacuity pin drifted: claims_none_rows = 18 != pinned 19 (...)
- 结论：**R128 可自然触发**，且附带 C18 空转漂移（真回跑补了行 ⇒ 断言要求重钉）。

### 实验 R129（TRIGGER_R129_EXPR_BROKEN，副本内 id31）
- 操作：把 id31 产物里的字面串 G2 rename+const-sync is NOT caught 替换为 G2 rename-CONST-SYNC-REMOVED is NOT caught，使校验式 grep=G2 rename\+const-sync is NOT caught 不再命中。
- exit 1，FAIL 4 行：
  1. FAIL  C7 id 31 expr grep=G2 mismatch (grep hits=0)
  2. FAIL  C11 id 31 claims-none but its check expression no longer holds (grep hits=0) :: grep=G2 rename\+const-sync is NOT caught (R129)
  3. C16b（现态基线）
  4. FAIL  C18 vacuity pin drifted: claims_none_rows = 18 != pinned 19 (...)
- 结论：**R129 可自然触发**，且附带 C7 校验式失配（同一内容改动被两道检查同时看见）。

### 已排除条件
- 仅做符号链接/硬链接镜像（inode 关系变化）不能触发 R128/R129，因两道口子读的是产物内容/校验式，不读 inode。
- 只新增一个更高版本号的台账目录而不改三个指针：不能触发非 C16b 的 FAIL（脚本自身登记为盲区，见 2b）。
- C20 无法通过 realpath/inode 变化触发（脚本无此 API）。

## 7. 自检统计（必做 5）

自检共 16 项，**16 PASS / 0 FAIL**。明细：
1. S1 gate sha256 与直接读一致 PASS
2. S2 realpath 计数 == 0 PASS
3. S3 st_ino 计数 == 0 PASS
4. S4 os.stat 计数 == 0 PASS
5. S5 live exit == 1 PASS
6. S6 live FAIL 数 == 1 PASS
7. S7 live 唯一 FAIL 为 C16b PASS
8. S8 硬链接正控 C20 ok PASS
9. S9 LEDGER 不一致触发 C20 FAIL PASS
10. S10 symlink inode 与 alt 不同（lstat）PASS
11. S11 symlink 正控 C20 仍 ok PASS
12. S12 第二字面量触发 C20 FAIL PASS
13. S13 R128 目标字面量存在 PASS
14. S14 R128 触发 (R128) FAIL PASS
15. S15 R129 目标字面量存在 PASS
16. S16 R129 触发 (R129) FAIL PASS

## 8. 产物与 tmp 说明

- 本卡产物：_r293/r293z/cardB/cardB_probe.py（复现脚本）、_r293/r293z/cardB/EVIDENCE_R293Z_B.md（本报告）、_r293/r293z/cardB/summary.json（机器摘要）、_r293/r293z/cardB/tmp/probe_results.json（原始证据）。
- tmp 目录内 mirror_* 为各实验镜像副本，保留供复核；其中被修改的文件均先在副本内 detach 硬链接（.bak 为源文件内容的普通副本），仓库源文件未被改动。
- 目录内另有 collect_evidence.py / run_experiments.py 及 tmp 下若干 .json/.log/sb* 等，为本卡派发前已存在的残留（时间戳 00:47..00:51），未由本脚本创建或修改，予以保留并说明。原残留的 build_summary.py 已被本卡的摘要生成脚本（同名）覆盖；cardB_probe.py 为本卡新建。
- 全程未启动 gamemd.exe，未修改四件套/FACT_INDEX/门禁源文件。

## 9. 结论

- 问题一：C20 当前不比较 realpath 与 inode，仅有 normpath 字符串一致性与 AST 版本字面量计数；「先写目录后改指针」升版顺序可绕过，且是脚本自登记的已知盲区（check_disc.py:1409..1415）。符号链接/硬链接改变 inode 不改变 C20 结果（实测 symlink 正控 C20 仍 ok）。
- 问题二：R128（产物含自述行）与 R129（校验式失效）两道 claims-none 口子均可在不改仓库源文件的前提下，仅通过文件系统内容修改自然触发 FAIL（实测 id31 两实验分别得到 (R128)/(R129) FAIL，exit 1）。
- 现态门禁 exit 1，唯一 FAIL C16b；与上一轮「仅 C16b」一致。R137 的 5 FAIL 已过期。
