# S419-R419-B　FACT_INDEX V658 回退史与门禁现态可升版性复核 EVIDENCE

- 任务编号：S419-R419-B（角色 executor / 家族 hy4 / provider magpie-anthropic / model work/cn:hy4flash-free）
- 性质：t628 静态只读复核；未修改 `check_disc.py`、`DISC_RECHECK.tsv`、`FACT_INDEX_CURRENT.md`、任何版本目录、四件套或其它业务文件。
- 一次性取证：全部数字来自一条 `python3` 命令（`/tmp/s419_B_probe.py`）实测输出；F01 行内二次分类与证据路径存在性为同一取证会话内的补充只读复算。
- 取证对象根：`/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14`（下称 R14）。

## 1. 指针声明表（FACT_INDEX_CURRENT.md）与磁盘实算

指针文件本体：`R14/FACT_INDEX_CURRENT.md`，实测 bytes=26864，LF=38，CR=0，sha256=`f766fb19d1a7e45d7768fe85a00a8b15512cde2650d32753d99d453c1b255bab`。

完整声明表关键字段（逐字实测）：

| 字段 | 声明值 |
|---|---|
| 版本目录 | `R17_R131_FACTINDEX_V657` |
| 相对路径 | `lead/next_re_20261117_r14/R17_R131_FACTINDEX_V657/FACT_INDEX.tsv` |
| sha256 | `54ba09d84e44136f661a5d904a11ddd864629cd3302176f8bff8621babd0c1ef` |
| 字节数 | `571709` |
| 行数 | `75（1 表头 + 62 数据行）` |
| 列 | `fact_id / statement / grade / evidence_paths / limitations` |
| 编码纪律 | `LF-only（CR = 0）` |
| 声明轮次 | `R293（V657（F01 追加 R293DD 组：六个派生 vptr 静态 store 地址与字节、六个 callee 零命中、栈槽与对象 vptr 语义边界；历史：V656（F01 追加 R293DC 组：七个 MultiplayerGameMode Initializer 虚表字节-backed 且两两不同，F01 链再证；slot0/slot1 函数体结构同构、类特异常量与 callee 不同；子类 vptr 安装点不在 12 体内须另证）；历史：R291（V649（…` （输出截断，原表为单行长文本） |

指针声明与磁盘实算对照：

| 项 | 声明 | 磁盘实算（V657） | 一致 |
|---|---|---|---|
| 版本目录 | R17_R131_FACTINDEX_V657 | 目录存在 | ✓ |
| 相对路径 | `lead/.../V657/FACT_INDEX.tsv` | 文件存在 | ✓ |
| sha256 | `54ba09d8…0c1ef` | `54ba09d8…0c1ef` | ✓ |
| 字节数 | 571709 | 571709 | ✓ |
| 行数（LF） | 75 | 75 | ✓ |

**结论**：当前指针仍指向 V657，且四项声明与磁盘逐项一致（正控全 True）。

## 2. V657 / V658 两个 FACT_INDEX.tsv 的实测与逐行 diff

| 版本 | bytes | sha256 | LF 行数 | CR 数 |
|---|---|---|---|---|
| V657 | 571709 | `54ba09d84e44136f661a5d904a11ddd864629cd3302176f8bff8621babd0c1ef` | 75 | 0 |
| V658 | 572925 | `55b3474984efeed914e915f39eda4a208a9e45e725b4ee7dfec04f9da5ef6dac` | 75 | 0 |

- `splitlines`：V657=75，V658=75（两版均 1 表头 + 74 行，其中声明说 62 数据行；实测计数以 75 行/LF=75 为准）。
- `difflib.SequenceMatcher(autojunk=False)` 结果：**ops=1，新增行=0，删除行=0，修改行对=1**（仅在原第 2 行 replace）。
- 差异行全部打印（共 2 行，未超 40，无截断）：
  - DEL V657[2]：fact_id=`F01`，grade=`[已证]`，行长度=28742 字符。
  - ADD V658[2]：fact_id=`F01`，grade=`[已证]`，行长度=29612 字符。
- fact_id / grade 均可解析（TSV 第 1、3 列）；差异行的 grade 两版均为 `[已证]`，未发生 grade 变更。

### 2.1 唯一差异行的机械归类（行内二次取证）

对 V657[2] 与 V658[2] 做字符级 diff：

| 插入位置（V658 内） | 长度 | 内容摘要 |
|---|---|---|
| F01 statement 偏移 17289 | 610 字符 | `**R294 独立补强**：R293DD 的栈槽注册括号实际起始于 0x5d7ce0（0x5d7cd6 是 ret，随后九条 nop），全表 exact-immediate 扫描得唯一外部直接 call 0x52caf6 -> 0x5d7ce0，字节 e8e5b10a00 与 PE 一致；正控 0x5d7ce0=1、负控 0x7ffffff0=0。五条 .data 标签串 Cooperative/FreeForAll/Unholy/Siege/ManBattle（0x830bcc/…/0x830bf4）经 token 关联分别对应 0x7eee80/8c/98/a4/b0 的 RTTI 名，七条 vt-4/COL+12/td+8 链名互异；0x56413f2e 签名实测在 td+8 首 dword（7/7），td+0 为 0x7f9594（7/7）；0x7eeebc 无对应 push 标签。标签关联不等于字符串同一性，也不证明运行时对象类型或分配。free 1372 11 轮/4.92 分、1373 15 轮/2.0 分无 OVERTIME；audit 1374 5 轮/2.13 分无 OVERTIME 并纠正 card A 目标与正控；主会话复算 9+4+1 主链项及审计 10/11（1 项为复算脚本正则假 FAIL，原始 TSV 六行重印确认）。` |
| F01 evidence_paths 偏移 19009 | 260 字符 | `_cardB/cardB.txt;_r294/EVIDENCE_R294.md;_r294/r294_lead/lead_recalc.txt;_r294/r294_lead/lead_followup.txt;_r294/r294_lead/lead_caller.txt;_r294/r294_lead/audit_recalc.txt;_r294/r294_cardA/cardA.py;…` |

关键词实测（F01 行）：`D7` V657=0 / V658=0；`逐 fid`=0/0；`逐fid`=0/0；`底数`=0/0；`evidence_path`=0/0；`R293DD` V657=2 / V658=3；`R293DC`=2/2；`MultiplayerGameMode`=3/3。

**机械归类**：V657→V658 的差异是**纯 R294 对 F01 的 statement + evidence_paths 追加**（R293DD 栈槽注册起始地址、caller 链、标签串与 RTTI 关联、R294 审计复算记录及 10 条证据路径），**不属于 D7 逐 fid 证据底数**；也不是 V656→V657 的 R293DD 内容（R293DD 原段在 V657 中已存在，V658 只追加 R294 独立补强）。差异可机械归类，非“无法归类”。

### 2.2 V658 新增证据路径存在性（只读核对）

`_r294/EVIDENCE_R294.md`、`_r294/r294_lead/lead_recalc.txt`、`lead_followup.txt`、`lead_caller.txt`、`audit_recalc.txt`、`_r294/r294_cardA/cardA.py`、`cardA.txt`、`_r294/r294_cardB/cardB.py`、`cardB.txt` 均存在（exists=True）；`_cardB/cardB.txt` 该字面路径不存在（exists=False，可能为相对其它根的路径；如实记录，不据此推断缺陷）。

## 3. 版本目录完整文件清单与候选底数文件

| 目录 | 文件数 | 相对路径 | bytes | sha256 |
|---|---|---|---|---|
| V657 | 1 | `FACT_INDEX.tsv` | 571709 | `54ba09d8…0c1ef` |
| V658 | 1 | `FACT_INDEX.tsv` | 572925 | `55b34749…6dac` |

两目录**各仅 1 个文件**，没有任何独立文件。**V658 中 D7/fid/evidence/底数 文件名命中 = []（空）**——V658 目录内不存在任何与 D7 或逐 fid 证据底数相关的文件。

在 R14 全树按文件名过滤 `d7|fid|evidence|底数`（大小写不敏感）：命中 **59** 项，前 40 项已打印（输出注明 `[TRUNCATED: 40 of 59 shown]`）。命中几乎全为 `R17_LEAD_BASELINE/*.bak`、`*_r29x*/**/evidence.py`、`EVIDENCE_*.md` 等通用证据/备份文件；**无任何一项位于 `R17_R131_FACTINDEX_V658/` 下**。因此不存在“V658 内含完整 D7 逐 fid 底数文件”的证据。

## 4. check_disc.py 门禁现态（子进程实测，timeout=55 s）

以 `python3 check_disc.py`（cwd=R14）运行，**exit code = 1**，stdout 共 31 行，完整捕获。关键行：

```
NOTE  C19 fact-layer link (pointer-driven): 'lead/next_re_20261117_r14/R17_R131_FACTINDEX_V657/FACT_INDEX.tsv' sha 54ba09d8 bytes 571709 ; facts_floors EXPECT_CUR/CUR_SHA256/TOTAL_BYTES all agree
NOTE  C20 three-way ledger path (runner/facts/pointer): all three resolve to '/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/R17_R131_FACTINDEX_V657/FACT_INDEX.tsv' ; C19 pointer state='ok'
C19 fact-layer link: ok(54ba09d8/571709/R17_R131_FACTINDEX_V657)
C20 three-way ledger path: ok(R17_R131_FACTINDEX_V657)
FAIL  C16 section(s) hollowed out (body below per-section floor): [(348, 13706, 13708), (350, 12664, 12676)] ...
FAIL  C16b unpinned sections 289 > 2 (ids [416, 417, 418, 419, 420, 421, 422, 423]): new sections must be pinned into C16_FLOORS deliberately ...
[exit 1] 2 FAIL
```

- **C19 = ok**（指针驱动，指向 V657，sha/bytes 与 facts_floors 常量一致）。
- **C20 = ok**（runner/facts/pointer 三方一致，均指 V657）。
- **C16 = FAIL**（节 348、350 正文低于钉定下界）；**C16b = FAIL**（未钉节 289 > 2）。
- FAIL 行共 2 条（均为 C16/C16b，**与 FACT_INDEX 版本/D7 底数无关**）；门禁现态并非“全部通过”。

## 5. 正反控

### 正控（声明 V657 与磁盘 V657 逐项一致）

`dir=True`、`relpath=True`、`sha_eq_disk=True`、`bytes_eq_disk=True`、`line_count_eq_disk=True`，**ALL_OK=True**。当前指针自洽，无过期。

### 反控 1：V658 sha256 与指针 sha256 必然不同

指针 sha=`54ba09d84e44136f661a5d904a11ddd864629cd3302176f8bff8621babd0c1ef`，磁盘 V658 sha=`55b3474984efeed914e915f39eda4a208a9e45e725b4ee7dfec04f9da5ef6dac`，实测**不相等=True**。仅凭目录存在而把指针改指 V658，C19 立刻会因 sha/bytes 不符而 FAIL（指针声明的 sha 不会自动变成 V658 的值）。

### 反控 2：把指针路径改成 V658 后 C20 是否仍 ok

不能在内存中运行“改指针后门禁”的模拟（演练会落盘，违反只读纪律；且 C20 的三方一致性依赖 `gate_runner.py` 与 `facts_floors.py` 的常量，单改指针必然制造不一致）。改为**静态复述 C20 源码逻辑**（`check_disc.py:1412-1543`，核心判定 1484-1543）：

1. C20 解析 `gate_runner.py` 的 `LEDGER`（AST，`:1495`、`:1513`）与 `facts_floors.EXPECT_CUR`（`:1491`），与指针绝对路径 `_c20_ptr`（来自 C19，`:1492`）逐一比对（`:1523`、`:1531`）。
2. 当前三者均指 V657，所以 C20=ok（`:1539-1542`）。
3. 若只把**指针**改为 V658：`gate_runner.LEDGER` 与 `facts_floors.EXPECT_CUR` 仍为 V657，于是 `:1531` 触发 `C20 gate_runner.LEDGER=...V657... vs pointer=...V658...`，且 C19 也会因 V658 sha/bytes 不符而进入非 `ok(` 状态、触发 `:1535-1538`。**结论：仅改指针 → C20 FAIL，不会 ok。**
4. 若同步把 `gate_runner.py` 与 `facts_floors.py` 三处常量全改为 V658 且指针声明同步为 V658 的 sha/bytes：C20 会恢复 ok——但这恰恰证明 **C20 只校验“三方指向同一份”，不校验“那份是不是当前版/是否含 D7 底数”**。源码 `:1436-1442` 自己声明了这一边界：
   > 「C20 只证三处指向同一绝对路径。至于『那份是否**当前版**』，本系统**无人覆盖**……要回答『是不是最新』必须反向枚举版本目录族，而三份源码对 os.listdir 版本目录的调用次数实测均为 0。故『建了新版本目录却忘记改指针』是本体系的**已知盲区**（_r182/r182g D1–D3 沙箱实测：建一个更高版本号的目录（复制现版台账）但不改任何指针 ⇒ check_disc exit 0、C19 与 C20 均报 ok、零告警）」。

## 6. 结论

### 6.1 V658 当前是否可升版

**不可裁定为“具备条件”**——严格地说，属于调度卡定义的第三种情形的变体：差异**可机械归类**，但归类的结果既不是“仅是 D7 底数且 V658 缺底数”，也不是“V658 内含完整 D7 底数且门禁全通过”，而是**纯 R294 的 F01 追加**。因此：

- **不满足“进入主会话升版决策”的充分条件**：调度卡要求的可升版条件是“V658 内含完整 D7 底数且经门禁现态全部通过”。实测 V658 无 D7/逐 fid 底数文件（两版目录均只有 1 个 TSV），且门禁现态 exit=1（C16/C16b FAIL，非全部通过）。
- **也不完全符合“回退理由仍成立”的字面前提**：字面前提是“差异仅是 D7 逐 fid 底数且 V658 缺底数”。实测差异不是 D7 底数，而是 R294 对 F01 的 statement/evidence_paths 追加；R293 记录的“D7 底数未同步”这一原始回退理由**不能由本次 V657→V658 差异直接复证**，本次差异本身与 D7 无关。

综合：**仅凭目录存在与当前证据，禁止升版；必须维持 V657**。如主会话希望以“R294 F01 追加”为由升 V658，需另行确认 R294 内容是否已获裁定收录、门禁 C16/C16b 是否另行处理，并按“先写目录后改指针”顺序同步三处常量（指针 sha/bytes/行数 + gate_runner + facts_floors）；这已在本次授权范围之外。

### 6.2 支持 / 缺失的证据

支持维持 V657：
- 指针声明与磁盘 V657 四项一致（正控 ALL_OK=True）。
- V658 与 V657 的 sha256 不同（572925 vs 571709 bytes），指针未声明 V658。
- V658 目录无 D7/fid/evidence/底数文件；R14 全树 59 个候选文件中无一个位于 V658 目录。
- 门禁现态 exit=1（C16/C16b FAIL），不满足“门禁现态全部通过”。

缺失 / 无法证明：
- 没有任何证据表明 V658 内含“完整 D7 逐 fid 证据底数”；相反，差异是 R294 F01 追加。
- R293 的“D7 底数未同步”回退史无法由本次两版 TSV 差异直接复现（差异主题不同）；本次对 `_r293` 递归文本扫描因镜像副本过多被中止（精确 PID 3803174 已终止），未从 R293 产物中检出 V658/D7 底数的直接文字记录——这是**未取得项**，不据此推断回退理由真假。

### 6.3 三个概念的严格区分

| 概念 | 本次实测 | 能证明什么 | 不能证明什么 |
|---|---|---|---|
| **目录存在** | `R17_R131_FACTINDEX_V658/` 存在，含 1 个 `FACT_INDEX.tsv`（572925 B / sha `55b34749…`） | 有人曾写出 V658 目录 | 不能证明 V658 是当前版；不能证明其内容已被收录或有 D7 底数 |
| **指针声明** | `FACT_INDEX_CURRENT.md` 声明 V657，sha/bytes/行数与磁盘一致 | 系统认定的当前版是 V657，且指针未过期 | 不声明 V657 内容为真（指针文件自身 `:28` 明确此边界） |
| **门禁 C20 路径一致** | C20=ok，三方（runner/facts/pointer）均指 V657 | 三处常量指向同一路径，无“第二份常量”漂移 | 不能证明“哪份是当前版”：源码 `:1436-1442` 明确 C20 不反向枚举版本目录，复制新目录不改指针仍 C20=ok；更不校验文件内容真假或 D7 底数完整性 |

**一句话判定**：V658 的目录存在不构成升版依据；指针现仍自洽地声明 V657；C20 的绿色只说明三方指向同一份，无法裁定“当前版是谁”。按现盘证据与调度卡门槛，**维持 V657，禁止凭目录存在升 V658**。
