# S418-R418-A  C11 十二个 landable id 现态复测与永不 FAIL 来源裁定

轮次: R418。角色: executor，家族 hy4。性质: t628 静态只读复测，未启动 gamemd.exe，
未修改 check_disc.py / DISC_RECHECK.tsv / 任何四件套，未写盘到 lead 目录。
证据获取: 一条 python3 命令一次输出全部 (a)-(e) 及正反控；门禁以 subprocess 捕获、timeout=55s。

## 0. 文件指纹（实测）

- check_disc.py 路径 lead/next_re_20261117_r14/check_disc.py
  sha256 = 5bec8916326bc873dec3afdbec02ccc769294ba1585a137691964ca8ff62e153
  lines = 1569, bytes = 78648
- DISC_RECHECK.tsv 路径 lead/next_re_20261117_r14/DISC_RECHECK.tsv
  sha256 = 31bdf1642bd8d10ed7ae9d310bc88242474f14c5dee39e5f214c8b5d43082314
  lines = 32, bytes = 10777
- DISC_UNVERIFIABLE.tsv（冻结档，旁证）
  sha256 = 5fc21cfece52f1e44525d9510c4cd2a6a08172c2b134be4686008355c4bf7f61
  lines = 13, bytes = 3014；与门禁内注册 FREEZE_SHA256 完全一致。

## (a) 常量 sha 与列表（AST 抽取，未执行门禁）

- C11_LANDABLE = {3,4,11,12,13,14,15,17,22,26,27,28}
  const_repr_sha256 = a2163d9f0f90616ed46c0561ec456ac86b51b37585255375933c180759e46e89
- C11B_PIN_GAP = [3,4,11,12,13,14,15,17,22,26,27,28]（同一组 12 个 id，有序）
  const_repr_sha256 = 6b4faf4511347dc27f234d729226cec3189a9dc2dded273c2c98822c243115ae
- C18_VACUOUS = {'c17_checked':0, 'c11_ok':0, 'claims_you_rows':12,
                 'frozen_rows':12, 'claims_none_rows':19}
  const_repr_sha256 = c4c95f79790b5fa936e4f782bbcb4a467a265b38948cb0f1b0518f59f7daa386
- C14_ROW_SHA const_repr_sha256 = 8c06104dd7ef1ab197fac31359bba7bb50d10be471da35418d07ec75f64046bd
- FREEZE_SHA256 = 5fc21cfece52f1e44525d9510c4cd2a6a08172c2b134be4686008355c4bf7f61
- C11_FROZEN（按门禁逐行解析冻结档）= [1,2,5,6,7,8,9,10,18,20,24,25]，n=12。
  注意：这 12 个冻结 id 与 12 个 landable id 完全不相交。

## (b) DISC_RECHECK.tsv 中 12 行的原始第 5/6/7 列

行号按 TSV 实际行（首行为表头）：
- id 3  (行4):  col5=lead\next_re_20261117_r14\R17_R61_FACTINDEX_V58\anchor_check.txt
                col6=grep=池未加载\(未核验\)\s+0
                col7=无（R129 裁定：自述行时间上不可能，已撤回声称）
- id 4  (行5):  col5=lead\next_re_20261117_r14\R17_R61_FACTINDEX_V58\anchor_check.txt
                col6=grep=节号体例通过\s+15
                col7=无（R129 裁定：自述行时间上不可能，已撤回声称）
- id 11 (行12): col5=lead\next_re_20261117_r14\_r38\checkC3_report.md
                col6=grep=控制组总判定：\*\*PASS
                col7=无（仅立条当轮自带）
- id 12 (行13): col5=lead\next_re_20261117_r14\_r38\checkC3_report.md
                col6=grep=闭集合声明（纪律\s*12①）
                col7=无（仅立条当轮自带）
- id 13 (行14): col5=lead\next_re_20261117_r14\_r38\checkC3.py
                col6=grep=控制组（四个子检查全都要）
                col7=无（仅立条当轮自带）
- id 14 (行15): col5=lead\next_re_20261117_r14\_r38\checkC3.py
                col6=grep=checkC3_report_FAIL\.md
                col7=无（仅立条当轮自带）
- id 15 (行16): col5=lead\next_re_20261117_r14\_r38\settle_iat.py
                col6=grepcount=所在节分布=3
                col7=无（仅立条当轮自带）
- id 17 (行18): col5=lead\next_re_20261117_r14\R16_MEASURE_EVID675\mev675.py
                col6=grepcount=out_excl=2
                col7=无（仅立条当轮自带）
- id 22 (行23): col5=lead\next_re_20261117_r14\R17_R84_T1_NARRATIVE\should_exclude.tsv
                col6=rows=1468 ✓(rows 1468 vs 1468)
                col7=无（R129 裁定：自述行时间上不可能，已撤回声称）
- id 26 (行27): col5=lead\next_re_20261117_r14\R17_R78_T1_RECLASS\files_tier_Cprime.tsv
                col6=rows=18712 ✓(rows 18712 vs 18712)
                col7=无（仅立条当轮自带）
- id 27 (行28): col5=lead\next_re_20261117_r14\R17_R81_T2_EVID\_verdicts.tsv
                col6=rows=1242 ✓(rows 1242 vs 1242)
                col7=无（R129 裁定：自述行时间上不可能，已撤回声称）
- id 28 (行29): col5=lead\next_re_20261117_r14\R17_R88_T1_SEMDEF\tier_final.tsv
                col6=rows=4518 ✓(rows 4518 vs 4518)
                col7=无（R129 裁定：自述行时间上不可能，已撤回声称）

7 行写着「无（R129 裁定：自述行时间上不可能，已撤回声称）」= id 3,4,22,27,28（5 行）以及
其余 id 11,12,13,14,15,17,26 写「无（仅立条当轮自带）」；合计 12 行全部以「无」开头。

## (c) 实跑 check_disc.py 的相关 stdout / FAIL 行

returncode = 1（stdout 30 行，stderr 0 行）；完整相关行如下：

  NOTE  C11b loadable-registry: declared=12 rows, gap(claims-none, can never FAIL)=12 ids=[3, 4, 11, 12, 13, 14, 15, 17, 22, 26, 27, 28]
  NOTE  C11 frozen-class registry loaded: 12 ids [1, 2, 5, 6, 7, 8, 9, 10, 18, 20, 24, 25] ; sha256=5fc21cfece52f1e4 OK
  NOTE  C11 col7 machine-check: ok=0 fail=0 frozen-unverifiable=12 claims-none=19
  NOTE  C12 frozen-anchor live-check: 12 frozen rows, 12 anchors hit
  NOTE  C12b frozen registry mirrors the live table: 12/12 rows identical on (sec, product, expr)
  NOTE  C18 vacuity: C17 checked=0, C11 ok=0 pinned (claims-有==frozen==12, claims-none=19) -- zero is STRUCTURAL, not incidental
  NOTE  C17 self-produced-line anachrony: checked=0 impossible=0 (pinned 0), reused-at={}, pin=e3b0c44298fc1c14
  C19 fact-layer link: ok(54ba09d8/571709/R17_R131_FACTINDEX_V657)
  C20 three-way ledger path: ok(R17_R131_FACTINDEX_V657)
  FAIL  C16 section(s) hollowed out (body below per-section floor): [(348, 13706, 13708), (350, 12664, 12676)] ...
  FAIL  C16b unpinned sections 288 > 2 (ids [416, 417, 418, 419, 420, 421, 422, 423]): new sections must be pinned into C16_FLOORS deliberately ...
  [exit 1] 2 FAIL

要点：当前门禁只有 C16 / C16b 两项 FAIL，与 C11 无关；C11 报 ok=0 fail=0；
C17 报 checked=0 impossible=0；C18 明确 zero is STRUCTURAL。
（这是 R14_COMMON 当前盘面状态，与调度卡描述「现态门禁只报 C16/C16b 两项」一致。）

## (d) 按 check_disc.py 的 C11 机检逻辑逐行分类（内存复算）

12 个 landable id 全部走 claims-none 分支（col7 以「无」开头），且两道 R128/R129 门均通过：
产物里没有本纪律 DISC_RECHECK 自述行、校验式在真产物上仍成立 → 计入 c11_unver。

  id=3   -> claims-none/unverifiable
  id=4   -> claims-none/unverifiable
  id=11  -> claims-none/unverifiable
  id=12  -> claims-none/unverifiable
  id=13  -> claims-none/unverifiable
  id=14  -> claims-none/unverifiable
  id=15  -> claims-none/unverifiable
  id=17  -> claims-none/unverifiable
  id=22  -> claims-none/unverifiable
  id=26  -> claims-none/unverifiable
  id=27  -> claims-none/unverifiable
  id=28  -> claims-none/unverifiable

即：12 个中 0 个 FAIL、0 个 frozen、0 个 ok、12 个 claims-none。
它们不在冻结档（C11_FROZEN 是另一组 12 个 id），所以「永不 FAIL」对这 12 个 id 而言
不是来自冻结档登记，而是来自 col7 声明「无」→ 永不进入 C11 ok/FAIL 判定路径。

## (e) 正反控

正控1：C11_LANDABLE == set(C11B_PIN_GAP) = True；与调度卡给的 12 id 集合也相等 = True。
正控2：C14_ROW_SHA 中 3/4/22/27/28 五键均可单独解析，值均为 64 hex，且与盘上
       (id,col2,col3,col4) 现算 sha256 逐行相等（recomputed_match=True）：
       id3  97879cafb1a2de25e8c36d044e1e47ff43156e9ff0481f9a46ca7794a61fb8f2
       id4  7abce6808c29cf9ef7eee62caeb85ebecf2537805e26b1ae55a12e21c1c9dc2c
       id22 3afbeca10b1839c1b9a551bf19259ae95c057ecce0e93be8f0aadc2f82e75d7f
       id27 1cdad3536710292933efb098277768f42bd21e1bb4163a23fb1009e5aaf7470b
       id28 e7783a0e5e7f2fcd7580fb441c917550525e785de78a6d06f4e8555a7889396e
反控1：id 999 不在 TSV（in TSV? False），也不在 C11_LANDABLE（False）。
反控2：内存中把 id3 第 7 列改成「有（后续轮回跑）」→
       FAIL:claims-recheck-no-valid-selfdesc(R1 line_count_for_discipline_3=0 (must be 1; produ...)
       说明门禁对这 12 行并非「无论内容如何都通过」：一旦声明回跑就会因无自述行而 FAIL。
       内存中把 id3 改回「无（R129 裁定）」→ claims-none/unverifiable（现态）。
反控3：claims-有集合 = [1,2,5,6,7,8,9,10,18,20,24,25] == C11_FROZEN（True）。
       这正是 C17 checked=0 / C11 ok=0 的结构性原因：唯一会进入 ok 路径的 12 行
       全是冻结档，冻结档语义上不可能自产出 DISC_RECHECK 行。

## 裁定

H1 成立（12 个 id 现态全是 claims-none、C11 ok=0、永不 FAIL 来自结构性不可证，非门禁 bug）。

分项裁定「永不 FAIL」的来源，按卡面给的三种候选：
1. 冻结档登记：对这 12 个 landable id **不是**来源（它们不在 C11_FROZEN）；但对
   C11 ok=0 / C17 checked=0 这一整体现象，是结构性来源——claims-有集合 == 冻结档集合。
2. 校验式不可机检：是来源之一但被两道门收紧——R128 禁止产物携带本纪律自述行，
   R129 要求校验式在真产物上仍成立。当前 12 行两道都过，故 ripe-but-claimed-none。
3. 自描述行缺失：是 ok=0 的直接原因——冻结档/claims-none 行结构上没有自述行，
   verify_recheck_line 返回 R1 line_count_for_discipline_N=0；C18 把它显式钉住为 0。

R137「5 FAIL」属于**文档过期**，不是门禁 bug 也未过期于实测：原 5 条时间上不可能的自述行
（id 3/4/22/27/28，声称 R55 却落在 R61/R84/R81/R88 产物里）已在 R129 从「有」降级为
「无」，C17_PIN 由 5 条塌成空集（pin sha = e3b0c442... 即空集 sha），故现态 0 FAIL。
按卡要求：如实记录为文档过期，不修改门禁。

C17/C18 的 checked/ok 是否确实为 0：**确认**。C17 checked=0 impossible=0；C18 中
c17_checked=0、c11_ok=0 与 C18_VACUOUS 钉住值一致，且 claims-有==frozen==12 的因果仍成立。

## 仍然无法机械判断的边界（如实声明）

1. 本轮未重新对 5 条 R129 降级的自述行做「时间不可能性」原始测量（那需要读行内 round=
   与产物路径 R<n> 逐条复算），只验证了现态 col7 已是「无」且产物中已无本纪律自述行、
   校验式仍成立。R137 所述 5 条的具体时间戳真相未被本卡独立重演，属于继承 R129 裁定。
2. 冻结档与 C14/C7 的 sha 钉是同源常量：改表+同步改常量者仍可过，钉只抬高成本、不防伪造；
   本轮只核对现态一致，不能证明「从未被同谋篡改」。
3. 对 12 个 landable id 的「是否应补真实回跑凭证」是业务裁定，不是门禁能判的事；门禁只保证
   一旦有人声称有、就必须拿出合规自述行（反控2 已证有分辨力）。
4. R14_COMMON 当前盘面本身的 C16/C16b 两项 FAIL（2 节低于下界、288 个未钉节）本卡不处理；
   它们不计入 C11 结论，但意味着整库此刻 exit 1。

收口：本轮未启动后台扫描进程；唯一曾在后台的是最初一次递归 glob，已按精确 PID 3575276
终止（非 pkill -f），无孤儿 check_disc 子进程残留。
