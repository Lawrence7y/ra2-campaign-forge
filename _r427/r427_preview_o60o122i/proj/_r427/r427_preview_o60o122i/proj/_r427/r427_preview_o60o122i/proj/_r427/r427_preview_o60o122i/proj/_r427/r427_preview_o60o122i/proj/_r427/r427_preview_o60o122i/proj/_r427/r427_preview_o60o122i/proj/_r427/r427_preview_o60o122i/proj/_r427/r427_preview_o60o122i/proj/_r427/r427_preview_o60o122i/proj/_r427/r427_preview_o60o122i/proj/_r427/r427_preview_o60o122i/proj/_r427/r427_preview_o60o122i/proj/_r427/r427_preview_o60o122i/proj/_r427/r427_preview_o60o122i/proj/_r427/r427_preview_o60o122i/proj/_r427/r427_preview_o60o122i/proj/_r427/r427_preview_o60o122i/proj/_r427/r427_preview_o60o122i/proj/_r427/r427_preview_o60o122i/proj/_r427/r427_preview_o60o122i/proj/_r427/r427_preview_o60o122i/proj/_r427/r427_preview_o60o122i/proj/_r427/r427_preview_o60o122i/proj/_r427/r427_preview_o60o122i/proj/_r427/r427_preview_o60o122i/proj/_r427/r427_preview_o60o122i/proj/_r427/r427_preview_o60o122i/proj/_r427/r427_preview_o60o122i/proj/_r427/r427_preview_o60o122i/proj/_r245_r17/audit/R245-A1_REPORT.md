# R245-A1 只读复核报告（audit / deepseek 家族）

对象：`_r245_r17/m/` 的 8 条结论。全部数字由本会话脚本独立复算，脚本在本目录 `a1_c1to4.py` `a2_c5to8.py` `a3_stores.py` `a4_final.py` `a5_verify.py` `a6_nine.py`。
未修改任何 `_r244_r17/` `_r245_r17/m/` 文件，未重跑全段反汇编（.text 只用 `stores.json` + R232 已有 `scan.pkl`）。

## 基线复算（与口径无关的硬数字）
```
COLS=1214  P(类)=954  VTS 键=1214  实体 vtable=1214（每条 COL 恰好 1 条 vtable）
BCA 记录总数=2615  BCA 中不同 pTD=988 = 954 有自身单元 + 34 无自身单元
|COL| 直方图 {1:860, 2:10, 3:6, 4:76, 5:1, 7:1}；每类都含 offset 0
(class,offset) 承载 >1 记录的位置=804（不违反记录数≠位置数，但 R245 未声明此数）
```

## 逐条判词

### 结论 1 — CONFIRMED
复算：`bcaoff!=colof` 的类 15 个（全部为真子集，`sum|COL-BCA|=0`）；缺口 `(class,offset)` 位置 **21**，其上记录 **26**；
26/26 记录的 pTD 属于 34 无自身单元类型，属于 954 有单元类型的 **0** 条。缺口位移多重集 `{4:5, 36:1, 172:2, 176:1, 240:6, 248:6}`；
反方向（有自身单元的槽）1913 条槽位中落在非 COL 位移上的 **0** 条。
补充口径数：无单元类型的槽共 702 条，其中发射 676、不发射 26（=缺口记录）。
复算命令：`python3 audit/a1_c1to4.py`（CLAIM 1 段）。

### 结论 2 — CONFIRMED（数字全对；卡片名称有 3 处不精确）
复算：34 个无自身单元类型**全部**至少有一个 BCA 槽（无"零槽"类型）；NEVER=5 / ALWAYS=29 / MIXED=**0**；
5 类槽数 5+5+9+6+1=**26** = 缺口记录数；29 = 20（只出现在偏移 0）+ 9（有非零偏移证据）。
9 个非零证据类型与槽/宿主数：`UIUnknown` 290/189、`UIPersist` 90/90、`UIPersistStream` 90/90、`UIRTTITypeInfo` 78/78、
`UIClassFactory` 78/78、`UILocomotion` 12/12、`UIGameMap` 9/9、`UIPiggyback` 6/6、`UIHouse/IFlyControl/ILinkStream/...` 各 1/1。
偏差（名称层面）：实测全名是 `.?AVCComObjectRootBase@ATL@@`（卡片写 `CComObjectRootBase`）与
`.?AV?$CComObjectRootEx@VCComMultiThreadModel@ATL@@@ATL@@`（卡片写 `CComObjectRootEx<CComMultiThreadModel>`）；
集合相等判定（按全名）为 True，其余 3 个名称与卡片一致。

### 结论 3 — PARTIAL
成立的部分：`pred = {0} ∪ {mdisp : pTD ∈ 954+29}` 在 954 个类上违例 **0**，`sum|pred|=1214`、`sum|colof|=1214`、实体 vtable 1214，三者相等；
非零 COL 偏移 260 = 159（由有自身单元槽支撑）+ 101（由无单元正证据支撑）；有 13 个类的非零偏移**只能**由无单元正证据解释。
不成立的部分：这不是"定律"而是**带自由参数的拟合**。证据强度实测：
- 把 20 个"只出现于偏移 0"的类型整体翻成"不发射"→ 违例 **0**（对结论无约束，确属自由参数）；
- 把 5 个负类型**逐个单独**翻成正 → 违例 86/81/86/81/81（顺序 UIRTTITypeInfo 家族…按名称序），
  全部 5 个一起翻 → 91；把 34 个全翻成正 → **15**。
- 9 个非零正证据**单独摘除任何一个**，违例均为 **0**；**没有任何一个类型是某个 (class,offset) 的唯一支撑**（sole-supplier 计数全为 0）。
  即 91 这个数只能由"9 个正证据全部否定"得到，单点可替代性为 100%。
判词：作为**描述性精确恒等式**成立（0 违例、1214 精确），作为**可证伪定律**未成立（无独立的正向预测力，正/负两侧都是拟合得到的）。

### 结论 4 — CONFIRMED（含一处表述需修正）
复算：34 = 5（强制负）+ 9（非零正证据）+ 20（只出现于偏移 0）+ 0（从未出现在任何 BCA）；无"零槽"类型，故 m7 的 `5+22+2+5` 分法不适用，正确分法是 `5+9+20+0`。
20 个只出现于偏移 0 的类型对颜色**零约束**已验证（整体翻转违例 0）。
需修正的表述：「9 个有非零偏移的正证据」并不等于「有约束力」——见结论 3，9 个各自可被其他类型替代，联合才有约束。
20 个"只出现于偏移 0"的类型列表：UIApplication, UIChatEvent@WOL, UIClassFactory, UIConnectionPoint, UIDownloadEvent@WOL,
UIEnumConnectionPoints, UIEnumConnections, UIGameMap, UINetUtilEvent@WOL, UIPersist, UIPersistStream, UISequentialStream,
UIStream, UISwizzle, UIWOLBrowserEvent, DynamicVectorClass<DiskID>, Node<INIEntry>, Node<MixFileClass>, CDownloadEventSink, DiskSwap。

### 结论 5 — PARTIAL
成立：4 个 split 全部 0 违例（low/high/even/odd，各 fit 477 / predict 477）。
不成立/需降级的部分：
1. **4 个 split 实际只有 2 个独立划分**（升序切半与奇偶切半各测两个方向），不是 4 个独立验证。
2. 负方向在 4 个 split 中**只有 2 个**真正被检验到全部 5 个负类型：test 半区里出现过的负类型数 = low 5/5、high **2/5**、even 4/5、odd 5/5；
   gap 宿主落入 test 半区的只有 8/15、7/15、8/15、7/15。
3. 之所以必然 0 违例：**任何"不出现在 test 半区任何非零偏移上"的类型，其颜色无法影响预测**；test 类的预测只取决于已拟合的正证据。
   证据：全类集上单独翻任一正类型 → 违例 0；且 20 个 offset-0-only 类型翻转也 0 违例。故 CV 通过是构造使然。
4. 留一法：`BounceClass` 只有 **1 个宿主**，留出该宿主后该类型在 fit 集中不可观测 → 该条的"被钉住"是空洞的；其余 4 个（5/5/6/9 宿主）成立。
   另：`m9_cv.py:59` 的断言 `all(x is not None for x in [1])` 是**恒真**，LOO1 实际未做断言——报告的 LOO 结论没有断言支撑。
判词：数字（0 违例、5 类宿主数 5/1/5/6/9）复核一致，但"四折交叉验证"的推断力被高估。

### 结论 6 — PARTIAL
成立：`stores.json` 自洽复现——`ninst=1150117`、`stores=3216`、负位移 **5**、涉及类 **640**、`distinct(reg,disp)=99`；
21 个缺口位置在该表的位移集合里出现 **0** 次；非零 COL 偏移基准命中率 **223/260 = 0.8577**（全 COL 为 850/1214 = 0.7002）。
不成立的部分：
1. **口径**：1150117 是 m6 的**线性扫描** `disasm_lite` 指令数；R232 权威指令流（endmap 指令起点）为 **1394097**，差 243980。
   两个数都不是"全段指令数"的同一口径，卡片未标注。
2. 我用 R232 权威流独立复算同一条件（imm32 ∈ vftable 集合、dst 为 `[reg+disp]`）得 **5729** 条，而 `stores.json` 只有 3216：
   被丢弃的 2513 条中，**1337 条是 `[esp/ebp+disp]` 栈上 vfptr 存点**（195 个类）、**341 条是绝对地址 `[0x87f5d8]` 全局存点**（242 个类）、835 条为其他寄存器相对。
   m6 的正则主动排除栈，且完全不匹配绝对地址形式 → 3216 是**被裁掉后的子集**，不是全量。这会系统性削弱结论 8 的"informative 宿主"覆盖。
3. **0/21 是定义蕴含，不是证据**：VTS 由 COL 表反推（vtable→COL→(pTD,off)），故每个存点都携带一个 COL 对的 off；
   缺口位移在 X 上没有 COL，就不可能有 vtable，也就不可能有存点。因此"缺口位置 0 命中"永远无法失败。
   实测：`stores whose (td,off) is a COL pair = 3216/3216`；`gap positions that could ever match = 0`；15 个缺口类中 14 个另有存点。
判词：数字对，但"0/21 且基准 85.8%"的**推断**被高估为证据；真实可用的对照应是"非零 COL 偏移 223/260"这一条。

### 结论 7 — REFUTED
实测存点与 COL 偏移的关系三分（合计 3216）：
```
disp == COLoffset            : 3009
COLoffset == 0, disp != 0    : 168   <-- 卡片完全未提
disp == 0,    COLoffset != 0 :  39   <-- 卡片称"除这 39 条外一切相等"
```
=> 「除这 39 条外一切存点的位移都等于该 vtable 的 COL 偏移」为**假**：位移不等于 COL 偏移的存点共 **207** 条，不是 39 条。
168 条中：0 条落在该类别的其它 COL 偏移上，0 条落在缺口偏移上；涉及 83 个类，位移分布从 -8 到 259408
（实例 `0x410174 mov dword ptr [eax+8],0x7e1fbc`，`INoticeSink` 只有 COL 偏移 0）。
39 条本身的性质（`(off,disp)` 全为 (4,0)）成立，BulletClass 实例字节复核一致：
```
00466415  lea eax,[esi+4]
00466425  mov dword ptr [esi],0x7e46e4      ; COL off 0 的 vtable
0046642b  mov dword ptr [eax],0x7e46c8      ; COL off 4 的 vtable
```
但机制说法"`lea reg,[obj+4]` 后 `mov [reg],vftable`"在**同寄存器 +32 字节窗口**内只能解释 **10/39**；
其余 29 条的基址寄存器在窗口外被设置（例 `0x41b4e7 mov [ebx],0x7e2288`，ebx=obj+4 由更早指令给出）。
另有 39/39 与 200/200 的对照显示"同类 offset-0 存点临近"对普通存点同样成立（200/200），故该结构特征无区分力。

### 结论 8 — REFUTED（作为"独立判别"的推断）
数字成立：5 个负类型在其有存点的宿主上命中 0（informative 合计 25 个槽、stored 0）；
26 个有 informative 宿主的正类型 stored 全部 >0（ALWAYS informative 499、stored 491）。
但「即存点表独立地把 5 个负类型分出来」不成立：
1. 存点的类别归属 100% 来自 `VT`（COL 表反推），3216/3216 的 `td ∈ CLASS`；表里根本没有无单元类型的条目。
   "命中/不命中"只反映该 (class,offset) 有没有 COL，而有没有 COL 正是被检验对象 → **循环**。
2. 5 个负类型的 25 个 informative 槽**在原理上都不可能被存点命中**（缺口位移无 COL ⇒ 无 vtable ⇒ 无存点），
   故"命中 0"是必然，不构成对负颜色的独立支持。同理正侧那 8 个未命中（499-491）也全部是缺口位移。
3. 若要想真正独立，需要栈/全局存点（结论 6 中被丢弃的 1337+341 条）或非 vftable-imm 的写入形式；当前表做不到。

## 汇总
- CONFIRMED **3** 条：1、2、4
- PARTIAL **3** 条：3、5、6
- REFUTED **2** 条：7、8

## 口径问题清单（按严重度）
1. **类级/槽级混用（结论 3、8）**：把"COL 偏移集合"（类级）与"槽是否发射"（槽级）当成同一证据链；3216 条存点都是类级 COL 派生，无法给槽级颜色提供独立信息。
2. **定义蕴含当证据（结论 6 C5/C8、结论 8）**：缺口位移无 COL ⇒ 无 vtable ⇒ 无存点，0 命中恒真。
3. **软基数当硬事实（结论 6）**："1150117 / 3216"是 m6 的扫描条件产物；同条件独立复算 5729，权威指令流 1394097。
4. **位置数与记录数（结论 1、2）**：21 vs 26 已区分正确；但另有 804 个 `(class,offset)` 承载多记录未声明，易被误读为"每位置 1 记录"。
5. **名称串（结论 2、4）**：5 个负类型中 3 个在卡片里被截断（丢 `@ATL@@` / 丢了 `?$CComObjectRootEx@V...@@@ATL@@` 的完整形），按全名做集合相等才能判定为 True。
6. **成语式断言（结论 5）**：`m9_cv.py:59` 恒真断言；4 个 split 实为 2 个划分的两方向。

## 复算最小命令
```bash
cd /home/t628/projects/ra2-campaign-forge
python3 _r245_r17/audit/a1_c1to4.py    # 基线 + 结论 1-4（含独立 CHD 扫描 945/954，34 个无单元类型 0 命中）
python3 _r245_r17/audit/a2_c5to8.py    # 结论 5-8
python3 _r245_r17/audit/a3_stores.py   # 存点三分、lea 结构测试、2513 条被丢弃存点
python3 _r245_r17/audit/a4_final.py    # 整体翻转/单点翻转、CV 信息量、循环性形式检验
python3 _r245_r17/audit/a5_verify.py   # 168 条异常存点、丢弃存点构成
```
单条自校验（结论 7 的核心反例，一行）：
```bash
python3 -c "
import json,collections
S=json.load(open('_r245_r17/m/stores.json'))['stores']
print(collections.Counter('eq' if s[2]==s[4] else ('off0' if s[4]==0 else 'disp0') for s in S))"
# Counter({'eq': 3009, 'off0': 168, 'disp0': 39})
```
