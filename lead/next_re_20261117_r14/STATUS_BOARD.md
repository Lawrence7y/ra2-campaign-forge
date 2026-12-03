## R293AE（2026-12-03）
- 静态本体：0x87e8b8 28 处 this 装载聚类订正为 0x42d170 18/0x42c1c0 4/0x42ac00 2/0x42c900 2/0x42a6d0 1/jmp 0x42a900 1；0x42d170 两处 ff /2，0x685120 唯一调用者 0x67e685 且 eax 静态为 0。free 卡 1252/1253 实跑 4/10 轮、审计 1254 实跑 18 轮无 OVERTIME，主会话 20 PASS。证据 _r293/r293ae/EVIDENCE_R293AE.md。
## R293AF · 静态本体 + 跨家族审计

- 主攻：0x42d170 两处 ff /2 前置对象：0x42d18e 的 esi=this+0x74 3 元素步长 0x18 数组，0x42d204 的 edx=[edi]，edi 来自 caller 栈出参 [esp+0x24]（0x583180 两次调用）。审计订正：0x42d1d2/0x42d1e9 读 caller 栈出参首 dword，非返回对象；0x42c1c0/0x42a624 [ecx+0x4c] 三数组步长为 4，0x18 属 0x42d182 另一循环。0x87f810 引用 2 处、0x87e8b8 的 28 条 mov ecx,imm 无写链。
- 子代理：free 1256/1257 实跑 6/5 轮无 OVERTIME，审计 1258 实跑 36 轮 OVERTIME（14.93' vs 8'）；C2/C5 CONFIRMED，C3/C4 两处实质订正由主会话复算采纳。lead_recalc 84 PASS/0 FAIL。四件套 CR 1081/337/137/0，看板 255 行，归档 CR=2952。证据 _r293/r293af/EVIDENCE_R293AF.md。

## R293AG · 静态本体 + 跨家族审计

- 主攻：0x42d170 循环 3×0x18 数组 [this+0x74] 元素仅首 dword 作虚调用分派；审计 M1 订正 18 caller 最近 ecx 写者全为 mov ecx,0x87e8b8（imm=18，非 14/4），this 恒 0x87e8b8，元素首址 0x87e92c/944/95c 字面引用 0。0x87f7e8 写链 1 处 0x40d1b2→0x7e1964（与 0x87e8b8 不同对象）。0x87f810 两读无写、0x42a624 无 E8/E9 入口仅 0x42a611 js，三数组步长 4 宽 4。
- 子代理：free 1260/1261 实跑 16/9 轮（1260 OVERTIME 12.83'），审计 1262 实跑 44 轮 OVERTIME 15.63'，C3/C9 PARTIAL 的 M1-M4 由主会话复算采纳。lead_recalc 83+12+10 PASS/0 FAIL。四件套 2.407/§1460/AAA/R293AG，看板行数 <=300，归档 CR=2952。证据 _r293/r293ag/EVIDENCE_R293AG.md。

## R293AH · 静态本体：0x7e1964 虚表 16 项闭合 + 0x42d204 的 0x84 不可直接归因

- 主攻：0x7e1964 16 项目标全落 .text，raw/TSV 双路闭合；imm32 64197e00 共 4 处，0x40d1b2 写全局 0x87f7e8，另 3 处为构造写 this 首字段并同写 0x7e195c，证明可复用类 vptr。E8 到目标共 163、E9 0；6 处 ff51 候选最近 ecx 写者全为 mov ecx,[reg]，严格 vptr 分派 0。0x583180 出参写静态不可闭合；0x84 超出 16 项表 disp 0..0x3c。
- 子代理：free 1264/1265 申请80实跑10/14轮（1264 OVERTIME 8.37' vs 8.0'）；审计 1266 申请50轮本轮预算内未交付，结论一律以主会话复算为准。主会话 lead_recalc 116 PASS/0 FAIL，订正 E8 rel32 小端回算误报全 0 为实测 163。
- 写入：四件套 2.408/§1461/ABB/R293AH，看板归档最早两段；wx 备份+sha/CR 断言+回读全过，CR 1081/337/137/0/2952。证据 _r293/r293ah/EVIDENCE_R293AH.md。

## R293AI · 静态本体：0x7e195c 32 项表与 0x7e1964 共享前 16 虚函数

- 主攻：raw 0x3e195c 起 128 字节解 32 dword，31 项落 .text、slot1 0x7fab38 落 .rdata；slot2..17 与 0x7e1964 16 项全等，slot18..31 扩 14 槽。imm32 5c197e00 共 4 处写、64197e00 共 4 处写，[0x884d00] 引用仅 1 无装载、第二 vptr 分派链 0。初始踏勘首 dword 0x7fa9b8 与算术 0x5518/0x84 错均被两卡独立订正。
- 子代理：free 1268/1269 申请80实跑14/5轮无 OVERTIME；审计 1270 申请50实跑28轮 OVERTIME 8.03 vs 8.0，C2/C3/C4/C5/C6/C7/C8 CONFIRMED，C1/C9/C10 PARTIAL 为子代理报告文字瑕疵经主会话复算。主会话 lead_recalc 100 PASS/0 FAIL + 审计清单 12/13 PASS（自算窗口错重算订正）。
- 写入：四件套 2.409/§1462/ABC/R293AI，wx 备份+sha/CR 断言，CR 1081/337/137/0/2952。证据 _r293/r293ai/EVIDENCE_R293AI.md。



## R293AJ · 静态本体：0x7e195c 扩展槽调用者与三处双 vptr 写

- 主攻：14 扩展槽中 8 目标 41 条 E8 直接引用（0x5bda80=12/0x5bdc80=11/0x654490=8/0x565b00=3/0x5bdaa0=2/0x577920=2/0x653f50=2/0x56bbe0=1），E9=0，全部 ecx=0x87f7e8；6 目标零直接引用。三处 [this]=0x7e1964 与 [this+0x5518]=0x7e195c 写为同一 this 连续双 vptr 写，三入口 E8 caller 0/1/1，0x42d170 的 18 caller 全为 ecx=0x87e8b8。
- 子代理：free 1272/1273 申请80实跑16/23轮（1273 OVERTIME 8.6'），审计 1274 申请50实跑26轮 OVERTIME 14.18'；C2/C3/C4/C5/C6/C7/C9/C10 CONFIRMED、C1/C8/C11 PARTIAL 文字瑕疵经主会话复算订正。lead_recalc 43 PASS/0 FAIL。
- 写入：四件套 2.410/§1463/ABD/R293AJ；wx 备份+sha/CR 断言+回读全过，CR 1081/337/137/0，看板 257 行，归档 CR=2952。证据 _r293/r293aj/EVIDENCE_R293AJ.md。


## R293AK · 静态本体：六目标零静态引用与两族 imm 引用画像

- 主攻：六个零 E8/E9 扩展目标在 TSV 裸字节/操作数文本 0 命中、槽地址 imm 装载 0 处、EXE .text 内 0 处，.rdata 对齐虚表指针命中 3/9/1/8/8/2；0x87f7e8/0x87e8b8 的 mov ecx 为 3691/28、ff /2 伴随 182/0、全局写 1/0、.data 初值 0x310030/0x409，函数边界重合 10 处。cardB 把无全局写误标 FAIL 并写 CANNOT_TYPE，主会话复算订正为引用画像可区分但非函数级互斥。
- 子代理：free 1276/1277 申请80实跑13/14轮（1277 OVERTIME 10.2'），审计 1278 申请50轮；主会话 lead_recalc 50 PASS/0 FAIL、audit_recalc 33 PASS/0 FAIL。
- 写入：四件套 2.411/§1464/ABE/R293AK；wx 备份+sha/CR 断言+回读全过，CR 1081/337/137/0，看板 255 行，归档 CR=2952。证据 _r293/r293ak/EVIDENCE_R293AK.md。


## R293AL · .rdata 虚表数组归属与 ret 边界核验

- 主攻：六目标 31 处 4 字节对齐出现全落 .rdata，0x7e195c 基表槽号 18/19/23/24/26/28，0x7edff4/0x7f10d4 等窗口仅部分槽重合且无写点/操作数引用；静态只固化虚表数据用途。10 处 ret 近似边界全为真 ret 类指令边界，E8/E9 落点 0，不能声称符号级函数入口；0x87f7e8/0x87e8b8 画像 3691/28、写点 1/0 可区分但不完全互斥。
- 子代理：free 1280/1282 申请80实跑7/23轮（1282 OVERTIME 8.25 分），审计 1283 无产物；主会话 lead_recalc 14 PASS/0 FAIL。
- 写入：四件套 2.412/§1465/ABF/R293AL；wx 备份+sha/CR 断言+回读全过，CR 1081/337/137/0，看板 266 行，归档 CR=2952。证据 _r293/r293al/EVIDENCE_R293AL.md。

## R293AM · 家族虚表窗口零写点与两族 E8 目标集合

- 主攻：12 个家族窗口 imm32 零写点零装载，DATA ONLY；基表 0x7e195c 四条写点保留。mov ecx 3691/28 装载，S7=212/S8=5 交集 0，0x42d170 18 caller；cardB 循环失效产出无效；审计 1287 REFUTED 主会话 ff 口径标注，复算 k=9 为 543/4、k=5 为 182/0。
- 子代理：free 1285 成功8轮、1286 OVERTIME 14.65分失败(-9)，审计 1287 申请50轮；cardB 无效由主会话 lead_recalc 9 POS/3 NEG 全 PASS 订正。
- 写入：四件套 2.413/§1466/TR/R293AM；归档 2 段，wx 备份+sha/CR 断言+回读全过。证据 _r293/r293am/EVIDENCE_R293AM.md。

## R293AN · 静态本体 + 跨家族审计

- 0x40d1b2/0x40d1bc 双 vptr 写链闭合；S8 27/27 ecx=0x87e8b8。free 1289/1290 (7/10 轮)、audit 1291 (10 轮)，无 OVERTIME，主会话完整复算通过。证据 _r293/r293an/EVIDENCE_R293AN.md。


## R293AO · 0x40d1b0 回调登记链与 0x7e1964 十六槽画像

- 主攻：0x40d19a push 0x40d1b0 唯一，经 0x7c978a/0x7c970c 写 [0xb78bc0,0xb78bbc) 数组且游标 +4；0x7e1964 16 槽 16/16 .text、7 槽 E8 直调合计 163、9 槽零直调。
- 子代理：free 1293/1294 申请80实跑6/13轮，audit 1295 申请50实跑33轮，均无 OVERTIME；主会话规则 D 复算数值 CONFIRMED、cardA “无法定位间接调用点”措辞 REFUTED 并订正。
- 写入：四件套 2.415/§1468/TR/R293AO；FACT_INDEX V654→V655（568459 B / fa278da9），C16 新钉 406..415、MASTERSHA/C16SHA 重钉；三闸 exit 0。证据 _r293/r293ao/EVIDENCE_R293AO.md。

## R293AP · 数组端点引用与零直调槽独立复核

- 主攻：0xb78bc0/0xb78bbc 16 条操作数引用全为内存形式，call/jmp 0；.text LE32 disp32 10/6 与 TSV 逐条对齐，登记去向可见、消费点未定位。0x7e1964 16 槽 16/16 .text，E8 163、E9 0，九槽零仅称数据槽。
- 子代理：free 1297 实跑 12 轮、1298 实跑 10 轮（OVERTIME 11.2 分 vs 8 分）、audit 1299 实跑 18 轮；主会话规则 D 全数值 CONFIRMED、REFUTED 一项、UNDETERMINED 一项。
- 写入：四件套 2.416/§1469/TR/R293AP；wx 备份+sha/CR 断言+回读全过。证据 _r293/r293ap/EVIDENCE_R293AP.md。
- 边界：0x7e1964=0x7e195c+8（基表槽 [2]），九张同族表十项全同六项覆写；“首 vptr/16 槽”命名维持 UNDETERMINED。

## R293AQ · 同族表严格口径与数组消费点订正

- 主攻：九张同族 16 槽表槽位矩阵复算一致（十项全同 0/1/2/6/9/11/12/13/14/15、六项覆写 3/4/5/7/8/10）；严格口径 call [reg+disp<=0x3c] 对表槽零命中，bracket 间接 call 23547、disp 限定 6032，维持静态数据槽。
- 订正：数组消费点 0x7cbe73 call eax（0x7cbe1c 尾向头遍历 [0xb78bc0,0xb78bbc)），bracket 口径 0 成立但“不可定位”REFUTED；0x87f7e8 两处间接调用 0x42933e/0x6933b1。
- 子代理：free 1301/1302 申请80轮、audit 1303 申请50轮，产物 DONE，实际轮次未回收（wait 轮询超时）；规则 D 主会话复算全 CONFIRMED；无 OVERTIME 归因、无孤儿。
- 写入：四件套 2.417/§1470/TR/R293AQ；wx 备份+sha/CR 断言+回读全过；CR 1081/337/137/0 保持，BOARD 行数 < 300。证据 _r293/r293aq/EVIDENCE_R293AQ.md。

## R293AR · 覆写槽消费扩展与上层调用链复算

- 主攻：六项覆写槽非 bracket 消费 CAT1 54/CAT2 0/CAT3 24/CAT4 27347（call+jmp 合并口径，精确四分 22734/813/3797/3）；同值直接 call 27 条不证明槽读取，维持静态数据槽、字段名 UNDETERMINED。11 个上层调用点经 0x7cbddc（8）/0x7cbded（3）两跳到 0x7cbe1c，字面直连四调用者 REFUTED 0/11；数组循环与九表无静态关联。
- 子代理：free 1305/1306 申请80轮、audit 1307 申请50轮；wait 600s 超时未回收实际轮次（无本体 OVERTIME 归因）；规则 D 主会话复算全 CONFIRMED、两处措辞/标签按审计收紧；无孤儿进程。
- 写入：四件套 2.418/§1471/TR/R293AR；wx 备份+sha/CR 断言+回读全过。证据 _r293/r293ar/EVIDENCE_R293AR.md。


## R293AS · 九表槽入口判据与槽外边界
- 主攻：144 槽 P=46/Q=134/R>0=78（边和 1476），随机基线 55/47/10/1000；仅支持代码指针数据槽有入口样值与直接入边，虚表读取/对象命名 UNDETERMINED。
- 边界：B+0x40/B+0x44/B+0x48 均 9/9 .text、入边 3/0/1；0x7e19ac 值 0x5bda80 有 12 入边但字面地址写/读/引用 0，同族扩展 REFUTED。
- 子代理：free 1309 实跑8轮、1310 实跑9轮（申请80轮）DONE；audit 1311 申请50轮产物未回收；规则 D 主会话复算全数值 CONFIRMED，无孤儿进程。
- 写入：四件套 2.419/§1472/TR/R293AS；wx 备份+sha/CR 断言+回读全过。证据 _r293/r293as/EVIDENCE_R293AS.md。

## R293AT · 槽外同值调用与基址写链闭环
- 取证：0x7e19ac 值 0x5bda80，12 条直接 call 入边全 E8；宿主块及 ±0x200 对九表基址字面引用 0，字面 dword .text 0，维持同值巧合不证运行期槽读取，偏移 0x48 超 16 槽窗口。
- 取证：家族 imm32 写 28（九表24+辅助4），0x7e1964 四写点分四函数语境，三条 this+0 伴 this+0x5518 双 vptr，一条写全局 0x87f7e8；0x87f7e8 两处间接调用所在函数对九表字面引用 0，维持旁证无静态关联。
- 子代理：free 1313实跑21轮、1314实跑44轮带 OVERTIME、audit 1315实跑34轮带 OVERTIME，10/10 PASS，规则 D 主会话复算 CONFIRMED，无孤儿。
- 写入：四件套 2.420/§1473/TR/R293AT，wx 备份+sha/CR 断言+回读全过。证据 _r293/r293at/EVIDENCE_R293AT.md、_r293/r293au/EVIDENCE_R293AU.md、_r293/r293av/AUDIT_R293AV.md。
## R293AW · 0x5bda80 宿主溯源与 0x5be0ad 写后槽读取链
- 取证：12 条 E8 rel32 call 0x5bda80 宿主窗口（ret/int3 边界）对九表族与负控引用均 0/12（三套窗口+半径加固）；全段正控 11/负控 4；同值巧合维持。
- 取证：0x5be0ad 写 [ebp]=0x7e1964（this+0 双 vptr，非全局），函数 0x5bdf70..0x5be6bf（ret 4，0x74f 字节）写后 0x83 字节处 mov edx,[ebp] → call [edx+0x60]（8b55008bcdff5260）等三条槽读取候选链；0x7e1964 起 55 项 .text 指针表（非16项），静态链成立但运行期值不可证，UNDETERMINED。
- 子代理：free 1317实跑18轮、1318实跑20轮（申请80轮，无OVERTIME）；audit 1319产物落盘但wait 660s超时exit143，主会话规则D复算含审计D1/D2/D5/D6/D10订正全 CONFIRMED，无孤儿。开局看板264行先归档最早2段至BOARD_ARCHIVE。
- 写入：四件套 2.421/§1474/TR/R293AW，wx 备份+sha/CR 断言+回读全过。证据 _r293/r293aw/EVIDENCE_R293AW.md、_r293/r293ax/EVIDENCE_R293AX.md、_r293/r293av2/AUDIT_R293AY.md。
## R293AZ · 0x7e1964 RTTI 命名与构造写链
- 取证：1216 COL 唯一命中 COL 0x7fab38（pVFTable=0x7e1964）→ TD 0x816c90 → .?AVMouseClass@@；symbols.json 同名同 55 vfunc，col_va=0x7fa9b8 为同类另一 vftable。
- 取证：imm32 0x7e1964 四写点 0x40d1b2/0x40d295/0x5bda4a/0x5be0ad；0x5bda62 [esi+0x5568] 与 0x5bda68 [esi+0x5518]=0x7e195c 证对象下界 >=0x556c；55 槽表及 1342 条 call [reg+0x48/0x58/0x60/0x70] 实测。
- 子代理：free 1321实跑4轮、1322实跑15轮（申请80轮无OVERTIME）；规则D主会话独立复算11/11 PASS（TD 名→COL→pVFTable 反向链），无孤儿。
- 写入：四件套 2.422/§1475/TR/R293AZ，wx 备份+sha/CR 断言+回读全过。证据 _r293/r293az/cardA/EVIDENCE_R293AZ.md、_r293/r293ba/cardB/EVIDENCE_R293BA.md、_r293/r293bb/lead_recalc.txt。

- R293BD/BE/BF 静态本体：0x40d195 唯一 E8 call 0x5bda40，this=静态全局 0x87f7e8（0x40d190 b9e8f78700），0x40d1b2/0x40d1bc 与 0x5bda4a/0x5bda68 双 vptr 写同构；55 槽 36 有 E8 入边合计 250、19 零、E9 0，0x5bda80 12、0x4f42f0 113。审计 C4 控制口径标签由 E8-only 订正为 E8∪E9 8514/stride154，computed-vs-operands 两口径并列。free 1325/1326、audit 1327（19轮），主会话复算 26/27 PASS。四件套 2.423/§1476/YY/看板260行，CR 1081/337/137/0/2952 全绿。运行期值/类型/触发须 win-main。

## R293BI/BJ · 间接分配器 edx 绑定与 +0x28 写二次检索（R294-R297 遗留收口）
- 本轮把 R294-R297 四轮未收口证据首次写入四件套；R295 析构器 0x556520（ret 4、零直接调用者）、R296 2385=2018 栈+367 非栈、R297 容器头 98 引用与七槽零直接入边。
- 追问 0x5d79d0 call [edx+4]：函数 0x5d7589..0x5d7cc8 内 edx 十次 dest 定义，末次 0x5d79be mov edx,[ecx]，REGISTER_DERIVED；四候选 vtable slot1 实测匹配但不能证明运行期绑定。
- 新 +0x28 写三处 0x431bb2 / 0x52570c / 0x528d9a，均无容器来源；元素可追溯写仍零，H2 维持。规则 D D1..D6 PASS，审计 C1..C5 主会话复算 PASS；订正 R297 0x5d8719 字节串为 c746140a000000。
- 子代理 #1329 hy4flash-free 申请80轮实跑8轮、#1330 deepseek 审计50轮上限实跑34轮交付304行5/0，订正 R295 构造器调用者为 0x544f74/0x54508f/0x68c4e2。四件套 2.424/§1477/ZZ/本条；开局看板 260 行先归档最早两段降到 245 行，CR 1081/337/137/0/2952 全绿，无孤儿。

## R293BK/BL/BN · 0x5d7590 栈槽定义源与 RTTI 归属
- 主攻静态问：0x5d79b5 的 [esp+0x78] 是否来自 0x52ace0 局部对象？含 callee ret-N 的 ESP 追踪显示唯一同槽写 0x5d759a 8954246c mov [esp+0x6c],edx（入口 EDX），判 H2 PARAMETER；三候选 0x5d75d2/0x5d761d/0x5d75ca 均不同槽。
- 独立检验：0x5d7582 写 0x7eee74 归属 InitializerBase@MultiplayerGameMode；0x52ace0 装 GenericNode/GenericList vptr（0x7e1b0c/0x7e1b04），0x5d7590 零虚表槽但有 6 个直接 E8 调用者均传 caller 栈对象，EXCLUDED 其为构造类型虚方法。
- 规则 D 主会话 10/10 PASS；free 1332 H1_PARTIAL（matching_writes 空且未建模 ret-N，主会话订正）、free 1333 EXCLUDED 41 PASS/0 FAIL；审计 1334 状态待回收。运行期对象类/间接调用目标留 win-main，F23/F35 禁止预估回填。
## R293CC/CE · 0x5d7590 入参 EDX 构造物 vptr 链
- 问题一 H1：六个 0x5d7590 调用点均在 0x5d7d3c..0x5d7e4a；六对 vptr 写 0x7eeebc/0x7eeeb0/0x7eeea4/0x7eee98/0x7eee8c/0x7eee80 与 EDX lea 槽位完全相等，分属六种 Initializer；0x7b4630 为 ret 4 使栈规一化成立。
- 问题二 H2：0x7eee74 九处 vptr 存储、两 vfunc 零直接入边、.rdata 零命中，相关函数三处间接槽调用无静态绑定，运行期目标留 win-main。
- 子代理：free 1336（卡 A，ECX 槽口径 H2 由主会话按 EDX 槽订正为 H1）、free 1337（卡 B，H2 与九处存储经复算确认）；规则 D 全通过。
- 控制：正控 0x5d7d45/0x5d7582 命中，负控 0x5d7d4d/0x7eee78 零；CR 1081/337/137/0/2952 全绿，未启动游戏。
- 证据：_r293/r293ce/EVIDENCE_R293CE.md。
- 审计订正：deepseek 1338 审计 C3 FAIL 系 capstone 线性扫描失步；主会话原始 E8 rel32 扫描独立复算得 6 处落点 0x5d7d5a/86/db2/de/e0a/e36，与其 C3span/C4/C5/C6/C7/C8/C9/C10 PASS 一致。
- 子代理轮次补记（后台 wait 回收）：free 1336 实跑 31 轮/5.88 分、free 1337 实跑 11 轮/3.08 分（各申请80轮，均无 OVERTIME）；audit 1338 实跑 25 轮/11.12 分（申请50轮，budget_min 8 触发 OVERTIME 标记），最终 audit.txt 10/10 PASS。
## R293CF/CG/CH · 六 Initializer 虚表槽布局 + saved EDX 链
- 问题一 H1：0x7eeebc/0x7eeeb0/0x7eeea4/0x7eee98/0x7eee8c/0x7eee80 六表各 2 槽，PE 槽值与 symbols.json vfuncs 全等，TD 名一一对应，12 槽 .text 合法；0x7eee8c 为 FreeForAll，负控 0x7eee7c/0x7eee78 零。
- 问题二 H2：0x5d759a 8954246c saved EDX 槽 -176 全窗唯一写；0x5d7655 字面同 disp 读不同槽；0x5d79d0/0x5d7b16/0x5d7bcc 三间接调用无链到 saved EDX。
- 审计 1342：C1/C2/C3/C5/C6/C7/C8 PASS，C4 FAIL 经主会话按 lea 实参非写订正，结论维持。free 1340 实跑9轮、1341 实跑11轮，audit 1342 超13分钟 OVERTIME。
- 控制：正控 0x7eee74 六表符号/TD 全匹配、三间接调用字节命中；负控 0x7eee7c/0x7eee78、r16、0x7fffffff 零。CR 1081/337/137/0/2952 全绿，未启动游戏，无孤儿。
- 证据：_r293/r293cf/EVIDENCE_R293CF.md。
## R293CF ERRATUM · Q2 改判 H1 与闭式 ESP 模型
- 最终审计 1342（41 轮/16.0 分 OVERTIME）回收后，主会话复算闭式 ESP：delta@ret=0，间接弹栈唯一解 24/8/8 与压栈数 6/2/2 一致，循环平衡；卡 B 旧模型 delta@ret=-212 不闭合。
- 0x5d759a 8954246c 写槽 -176 与 0x5d79b5 8b4c2478 读同槽 -176，中间无同槽写；0x5d79be 8b11 → 0x5d79d0 ff5204 call [edx+4] 数据流成立，Q2 改判 H1；另两处间接调用仍不连 saved EDX。
- 0x5d7655 规一化值订正 -292/-184，旧 -312/-204 作废；先前「C4 FAIL 为 lea 口径订正」的说法作废，以最终审计 C1/C2/C3/C4/C7/C8 PASS、C5/C6 FAIL 为准。
- 证据：_r293/r293cf/EVIDENCE_R293CF.md、_r293/r293cf/audit/audit.txt、_r293/r293cf/audit/r293_final.py；CR 1081/337/137/0/2952 不变，未启动游戏。
## R293CI · saved EDX 虚分派不可锁 + 0xabfda0 容器定名 + 门禁现态
- Q1 H2：六 Initializer vptr 常量在 0x5d7590..0x5d7cc8 内写 0、到安装区 E8 0；slot1 六值符号相等但 E8 边 0 ⇒ 运行期分派。四地址字节 8954246c/8b4c2478/8b11/ff5204 实测。
- Q2 H1：0x5d5af1 十字节写 [0xabfda0]=0x7eed20，0x5d79f5/0x5d7a05 重载；symbols.json 定名 DynamicVectorClass<MultiplayerGameMode*>，slot2(+8)=0x5d8730；订正直接 E8 边 0。负控 0xabfdfc 零。
- 门禁现态：exit 1、2 FAIL（C16 2.348 缺 2 / 2.350 缺 12 字节；C16b 未钉 416..428 共 13 节）；C11 ok=0/fail=0/frozen=12/claims-none=19，旧五 FAIL 已过期。自然真实行 UNDETERMINED，本轮不重钉。
- 子代理：free 1344/1345/1346 实跑 15/45/13 轮，audit 1347 实跑 13 轮 8/8 PASS CONFIRMED；规则 D 主会话复算 12 项全 PASS；卡 C 路径移正。开局看板 262 行先归档最早两段降到 247 行。CR 1081/337/137/0/2952 全绿，未启动游戏，无孤儿。
- 证据：_r293/r293ci/EVIDENCE_R293CI.md。
- R293CJ 静态本体两问：Q1 H1 0x5d8730 Set_Capacity（字段 {0,4,8,0xc,0xd,0x10}，E8 0x7c8e17/0x7c8b3d，E8/E9 边 0）；Q2 H2 0x5d8590 完整三 ret 字段缺 +0x10，与派生版实质不同，订正首 ret 截断。写点 8×0x7eed20+1×0x7eed40 全在 0xabfda0。free 1349 16 轮、1350 13 轮、audit 1351 21 轮 PARTIAL；规则 D 复算全 PASS，无 OVERTIME。CR 1081/337/137/0/2952 全绿，未启动游戏，无孤儿。
- 证据：_r293/r293cj/EVIDENCE_R293CJ.md。
## R293CK/CL (2026-12-03) · 容器 vptr 写点触发链与 slot2 双实现

- Q1 H1：0xabfda0 引用 29 = 立即写 9（7eed20 八/7eed40 一）+ reg 写 8（源均 7eed20，语义写 16）+ 地址装 10 + 真读 2。八立即写点中 0x5d604d/0x5d6181 经 0x5d89f0（0x5d609b/0x5d61cf）到 0x5d8a25 call 0x7c8e17，判静态容量分配候选；订正 0x5d89f0 与 0x7c93e8 首 ret 截断。
- Q2 H1：0x5d8730/0x5d8590 各 73 条、首 21 归一化指令同、首分歧 je/jne，派生版两 ret 含 +0x10、基类版三 ret 缺 +0x10/+0x14，属两独立实现；PE 与 symbols 证实 0x7eed20/0x7eed40 分属 DynamicVector/Vector，直接入边 0，H2 排除。
- free 1353 6 轮、1354 31 轮（曾 OOM 137 改流式）、audit 1355 10 轮 OVERTIME 输出 4000 字截断；规则 D 主会话 8+8 PASS，无 OVERTIME 误采信。CR 1081/337/137/0/2952 全绿，未启动游戏，无孤儿。
- 证据：_r293/r293ck/EVIDENCE_R293CK.md。

## R294 · 初始化器参数与全局容器构造顺序
- Q1 H1：0x5d89f0 六调用点 capacity/count 全零，0x5d8a25 分配分支无具体静态供给；Q2 H2：0x5d7d08 对 0xabfda0/4/b0/b4 零写，仅装 ecx 与读 0xabfdb0，为 rebinding-only。
- 关键顺序 0x5d86eb base 0x7eed40 → 0x5d8704 call 0x7c8e17 → 0x5d8713 derived 0x7eed20；基类对照 0x5d5b28 先 vptr 后 0x5d5b3d free。
- free 1357 21 轮/5.55 分、1358 29 轮/6.83 分无 OVERTIME；主会话 lead_recalc 30/30 PASS。门禁 exit 1、2 FAIL；C11 12 claims-none 永不 FAIL；F23/F35 不裁定不回填。
- 证据 _r294/EVIDENCE_R294.md。未启动游戏，无孤儿，CR 1081/337/137/0/2952 全绿。
## R293DB · 零容量宿主重置与 allocator 写回
- Q1 H1（订正）：0x5d5f62/0x5d79f0 宿主经 edi=0x7eed20 写 [0xabfda0] 分别 2/4 处并写 0xabfda4/b0/b4；是 CONSTANT_REGISTER 写，非 immediate store，精确语义名不可证。
- Q2 H1：0x5d86d0 27 条，0x5d8704 call 0x7c8e17 后 0x5d870c eax 写回 [esi+4]，再写 derived vptr、+0x14=10、+0x10=0；0x5d8730 0x5d87cb 写 +0x10，0x5d8590 无 +0x10/+0x14，精确窗口 +0x10 写 12 处、+0x14 写 1 处。
- free 1360 12 轮/4.45 分、1361 14 轮/3.03 分无 OVERTIME；audit 1362 回收超时转后台未采信；主会话 lead_recalc 38/38、audit_recalc 43/43。门禁 exit 1、2 FAIL，C11 12 claims-none；F23/F35 不裁定不回填。
- 证据 _r293/EVIDENCE_R293DB.md。未启动游戏，无取证孤儿，CR 1081/337/137/0/2952 全绿。

## R293DC · Initializer 七虚表与函数体同构
- Q1 H1：七个 Initializer 虚表（0x7eee74/80/8c/98/a4/b0/bc）vt 两槽与 PE dword 逐条一致，vt-4=COL、COL+12=td、td+8 内联名串七名匹配，vt 与槽对各 7 无别名；订正 vt-4=CHD 例外仅限 0x7eed20。
- Q2：slot0 七体 12 指令结构同构、slot1 六体 20 指令结构同构；严格 8 位掩码 12 组、任意位宽 1+1 组；七 slot0 全写基类 vptr 0x7eee74，子类 vptr 安装点另证。
- free 1364 9 轮/3.48 分、1365 11 轮/1.87 分、audit 1366 12 轮/5.15 分均无 OVERTIME；主会话 lead_recalc 88/88 PASS。F01 升 V656，门禁 C19/C20 绿、exit 1、2 FAIL（C16/C16b），C11 12 claims-none；F23/F35 不裁定不回填。
- 证据 _r293/r293dc/EVIDENCE_R293DC.md。未启动游戏，无孤儿，CR 1081/337/137/0/2952 全绿。

## 第 293 轮 · R293DD 派生 vptr 静态写站点
- 问题：六个派生 vt 的写入点是否在静态流中、是否在六个 slot1 callee 内。H1/H2 由 exact-immediate 全语料扫描 + PE 字节 + 函数体边界区分。
- 交付：六个派生 vt 各 1 处唯一 store（0x5d7e1c/0x5d7df0/0x5d7dc4/0x5d7d98/0x5d7d6c/0x5d7d45），PE 字节一致，ret 括号 (0x5d7cd6,0x5d7e49]；六个 callee 内派生 vt 命中 0，MPCooperative 首 ret 经 tail jmp 至 0x5c163c。栈槽 store 与对象 vptr 安装严格区分。
- free 1368 5 轮、1369 28 轮无 OVERTIME；audit 1370 17 轮 OVERTIME、A1-A6 全 PASS 且提语义边界；主会话 73/73 PASS。F01 升 V657 并补钉旧 7 条 EVID 路径，facts_floors 581/471 绿；check_disc exit 1、2 FAIL（C16/C16b），C19/C20 绿。
- 证据 _r293/r293dd/EVIDENCE_R293DD.md。未启动游戏，无孤儿，CR 1081/337/137/0/2952 全绿。

## 第 294 轮 · R294DE 注册函数外部调用者与标签串
- Q1 H1：0x5d7ce0 为真实入口，0x52caf6 call 0x5d7ce0 唯一外部直接入边，PE 字节 e8e5b10a00；correction: 0x5d7cd6 是 ret，card A 原目标与正控取错已由审计与主会话复算订正。
- Q2 H1：五串 Cooperative/FreeForAll/Unholy/Siege/ManBattle 关联五张派生 vt 的 RTTI 名，0x7eeebc 无 push；td+8 签名 0x56413f2e、td+0=0x7f9594，是卡面口径误植而非数据反例。
- free 1372 11 轮/4.92 分、1373 15 轮/2.0 分、audit 1374 5 轮/2.13 分均无 OVERTIME；主会话 lead/followup/caller 与 audit 10/11（1 项脚本正则假 FAIL）复算。FACT_INDEX V658 尝试回退 V657，G2/G3f 绿；check_disc exit 1、2 FAIL（C16/C16b）现态。
- 证据 _r294/EVIDENCE_R294.md。未启动游戏，无孤儿，CR 1081/337/137/0/2952 全绿。
## 第 295 轮 · R295LEAD Game Init 宿主定性 + Initializer 六分支同构
- 开局问题：0x52caf6 的 call 0x5d7ce0 是模式表注册总入口还是一次性初始化钩子；0x5d7ce0 六条 vptr 分支是否同构。判据：宿主字符串/入边/全局写形态，六分支 push 标签与三-call 实参。
- A 卡 #1376 hy4flash-free/exec 31/80 轮：H2；宿主 0x52c9c4..0x52cb4c 101 指令、末 ret 0x52cb4c，Init Commands/Game Init Completed 两串，call/jmp 入边 0/0/1（0x5d7ce0 唯一来自 0x52caf6），mode 数组 8 次迭代；0x52c963 jne 回边 ⇒ 措辞限定零 call/jmp 入边。
- B 卡 #1377 hy4flash-free/exec 21/80 轮：H1；六 store 0x7eeebc/b0/a4/98/8c/80 与六 push 标签 Battle..Cooperative 一一对应，卡面 0x7eeebc 无标签系口径误植；0x7b4630 41 条构造薄壳、0x7b46f0 11 条析构薄壳，反控 20+20 PASS。
- 审计 #1378 deepseek/audit 35/50 轮 [OVERTIME 10.7 分]：A 5/5 PASS、B 2 REFUTED 均卡面锚点错；三项提醒（jne 回边、逆序注册、产物重写快照）主会话复算采纳。主会话 45 PASS/1 卡面假 FAIL，insn.tsv 3677ef4c、gamemd.exe 73201cc0。
- 门禁 exit 1、2 FAIL（C16 348/350、C16b 22，新增 2.437 结构性递增），C19/C20 绿、FACT_INDEX V657 三路一致未回退。四件套 2.437/§1490/TT/看板 295 轮；备份 wx 独占 + 旧 sha/CR 断言。证据 _r295/r295lead/EVIDENCE_R295LEAD.md。
- 下轮待办：静态本体继续——① 沿 mode 数组 8 次迭代逐项定名并追 0x5d7ce0 六分支逆序注册语义（仅静态字节/insn.tsv）；② 对 0x7c8e17 分配器与 0x7c8b3d 释放器做函数体/调用者界面对照；③ 次优先门禁 C16 两节找自然真实行、C11 十二永不 FAIL id 现态复测；④ 台账 F24/F29 正文精度跨家族审计，F23/F35 grade 裁定。运行期对象身份/分配器返回值留 win-main；禁止元审计待办。

## 第 296 轮 · R296LEAD Initializer slot1 工厂差异 + MPModesMD.ini 注册器
- 开局问题：六 Initializer 子类 slot1 是否各自字段写入；共享 0x5d7590 是否按传入对象 vptr 分派。判据：函数体写入/tail-jmp、间接 call 前 vptr 来源、全局引用与静态入边。
- A 卡 #1380 hy4flash-free/exec 5/80 轮：六 slot1 各 22 指令、零 mov 写、零 jmp、零重叠；差异为分配 0x40×5/0x344×1 与六个互异构造函数；卡面 H2 系空集机械标签，tail-jmp 机制证伪。
- B 卡 #1381 hy4flash-free/exec 17/80 轮：0x5d7590 472 指令、27 直接 call 目标、3 间接 call、6 入边；全局操作数引用 50=28 存储+1 RMW+18 读+3 比较；0x7ea5f4 INIClass vt、0x830a18 MPModesMD.ini、0x7eed20 DynamicVectorClass of MultiplayerGameMode ⇒ INI 解析 + 全局列表注册，非按传参对象 vptr 分派。
- 审计 #1382 deepseek/audit 无交付结果并在 10 分钟等待上限超时；主会话 audit_recalc_lead 41/41 PASS 逐项覆盖 A1-A5/B1-B5，卡面 H2/H1 措辞均按原始 TSV 订正。lead_followup 20/20、factory_ctor_followup 6/6。gamemd 73201cc0、insn 3677ef4c、symbols 4446f4f6。
- 门禁 exit 1、2 FAIL（C16 348/350、C16b 22 结构性递增），C19/C20 绿、FACT_INDEX V657 三路一致未回退；看板 255 行无需归档。证据 _r296/r296lead/EVIDENCE_R296.md。
- 下轮待办：静态本体继续——① 沿六个 mode 对象主 vtable 0x7ee184/0x7ee50c/0x7ee6fc/0x7ee814/0x7ee424 与 MPCooperative 大构造继续追字段语义；② 追 0x7c8e17 分配器与 0x7c8b3d 释放器界面对照；③ 次优先门禁 C16 两节自然真实行、C11 十二永不 FAIL id 现态复测；④ 台账 F24/F29 正文精度跨家族审计、F23/F35 grade 裁定。运行期对象身份/容器值留 win-main；禁止元审计待办。



## R295LEAD（2026-12-03）· mode 构造体 vptr 异质性 + 分配/释放器宿主交集

- 静态本体主攻：Q1 H2，五 mode 薄壳构造 20 指令/1 写/1 类 vptr vs MPCooperative 0x5c1470 159/26/15；[esi] 四嵌入 DynamicVectorClass vt + [edi] MPCooperative vt 0x7ee27c，PE 12/12 PASS，+0x28 栈槽写不是元素写。Q2 H1 弱式，0x7c8e17/0x7c8b3d 宿主交集 584（466 alloc 先/118 反向），通用接口非严格配对。
- 子代理：#1384（27 轮/315 秒，H2）无 OVERTIME；#1385 首版 T1=0 口径错、自查修补中；#1386 audit 回收中，结论复算后采纳。
- 四件套：R14 2.439、台账 §1490、LEAD_LOCK VV、看板 R295LEAD；CR 1081/337/137/0/2952 全绿，wx 备份加 sha/CR 断言，看板开轮归档 2 段保持 <=300 行。check_disc exit 1、2 FAIL（C16 348/350、C16b 23），C19/C20 绿、V657 未回退。
- 未取得：运行期对象身份、嵌入成员偏移映射、+0x28 元素写站点留 win-main；F23/F35/F24/F29 次优先禁止预估。证据 _r297/r297lead/EVIDENCE_R297LEAD.md。

## R295LEAD（2026-12-03）· MPCooperative 五成员 this 偏移 + 通用堆 API 内核

- 静态本体主攻：0x5c1470 edi=this，五条 lea esi,[edi+disp] 定址 +0x58/+0xc4/+0x1a4/+0x264/+0x324，vt 写 0x7ee370/0x7e4e78/0x7e4e78/0x7ee350，本体 +0x0/0x7ee27c；两组 8 元素数组步长 0xc/0x18，末元素订正 0x118/0x24c/0x30c。0x7c9442/0x7c93e8 下层直接 IAT call KERNEL32.HeapAlloc/HeapFree，两入口零字段写。
- 子代理：free 卡 #1388 69 轮 OVERTIME、#1389 33 轮无 OVERTIME；deepseek 审计 #1390 21 轮 OVERTIME 输出截断于 P3；主会话 audit_recalc 19/19 PASS；审计发现三处硬写错字面量与两处截断由主会话复算订正。
- 门禁：exit 1，2 FAIL（C16 348/350；C16b 24 unpinned）；C19/C20 绿，V657 未回退；开轮已归档看板最老 2 段。
- 四件套 2.440/§1490/WW/R295LEAD；CR 1081/337/137/0/2952 全绿；备份 wx 独占 + 旧 sha/CR 断言 + 回读全过。证据 _r295/r295lead/EVIDENCE_R295.md。

## 第 295 轮 · R295C 静态本体两族初始化器 + 0x344 边界

- 静态本体主攻：0x5c5a30/0x477be0/0x5c5a80 三体各 18 指令写内部 vt 并读栈参数（H1），0x53ecb0 13 指令纯 0xff 填充（H3）；构造体四处外部 vt 覆盖 0x7ee370/0x7e4e78x2/0x7ee350，本体 vt 0x7ee27c。工厂 0x5d82b0 20 指令、分配 0x344、call 0x5c1470；+0x324 单向量最高字节 0x340，卡 B 的 160 字节越界主张 REFUTED。free #1392 20轮/#1393 12轮、audit #1394 16轮均无 OVERTIME，主会话复算 lead_recalc.py 24 行。
- 门禁现态：check_disc exit 1，2 FAIL（C16 348/350、C16b 25 unpinned）；C11 12 个 claims-none id，F23/F35 禁止预估，V657 未回退。
- 四件套：R14 2.441、台账 §1491、LEAD_LOCK XX、看板 R295C；开轮归档最老 2 段至 BOARD_ARCHIVE。CR 1081/337/137/0/2952 全绿，wx 备份加旧 sha/CR 断言加回读全过。证据 _r295c/EVIDENCE_R295C.md。未取得：工厂上层注册与运行期值留 win-main。
## R295D（2026-12-03）· 初始化体双 ret 分支与工厂静态注册链

- Q1 闭合 H1：0x5c5a30/0x477be0/0x5c5a80 三体各 27 指令、归一化差异 0；首 ret 条件 [esp+4]!=0 且 [esp+0xc]!=0，第二 ret 两路径由第二条 je 与五条分配链区分，尺寸 4*[esp+4]；PE 27/27 ×3。
- Q2 闭合 H2 侧：工厂 0x5d82b0 20 指令、唯一 push 0x344、call 0x7c8e17/0x5c1470，无绝对全局写；注册器窗 456 指令/15 全局，0xabfdxx 为 .data BSS 虚拟区（无文件字节），与工厂返回值无静态写链。
- 子代理：free #1396（26 轮/238 秒）/#1397（16 轮/212 秒）无 OVERTIME；deepseek 审计 #1398（30 轮/603 秒）标注 OVERTIME，P6 REFUTED。主会话 lead_recalc.py 68/68 PASS，独立确认 P6 订正。
- 门禁：check_disc exit 1、2 FAIL（C16 348/350、C16b 26 unpinned），C11 12 claims-none，C19/C20 绿、V657 未回退。
- 四件套：R14 2.442、台账 §1492、LEAD_LOCK YY、看板 R295D；开轮归档最老 2 段至 BOARD_ARCHIVE。CR 1081/337/137/0/2952 全绿；wx 备份加旧 sha/CR 断言加回读全过。证据 _r295d/EVIDENCE_R295D.md。未取得：工厂上层注册与运行期值留 win-main。
## R295E（2026-12-03）· 初始化调用实参来源与全局容器四槽画像

- Q1 静态调用者实参：0x5c14a0 -> 0x5c5a30 与 0x69bd77 -> 0x5c5a30 均由 xor reg,reg 后两次 push 同寄存器证明传入 (0,0)；0x5c152b -> 0x5c5a80 在 30 条静态窗内 push ebx 无定义写，判 UNKNOWN，不冒充已证零。三处均非 (n,0)/(0,n) 静态证据。PE 字节核验窗口 5/5，正反控 3/3。
- Q2 四全局槽：98 条引用覆盖 0xabfda0/0xabfda4/0xabfdb0/0xabfdb4（29/22/29/18）；0xabfda0 的 vt 立即数写 9 次、0xabfdb4 的 0xa 写 8 次，20 行内配对 14 次，H1 单一容器头（vptr/count/capacity/reserve）受支持，H2 偶然并列被拒；四址为 .data BSS，无文件字节，不推断运行期值。0x5d7ce0 直调 1、0x5d82b0 直调 0，两窗对四槽零写。
- 子代理：free #1400（29 轮/481 秒）有 0.02 分钟 OVERTIME 标记、#1401（30 轮/441 秒）无 OVERTIME；deepseek #1402（18 轮/375 秒）无 OVERTIME，P4/P8 为审计陈述失准而卡片正确，P10 cardB.py 两个反引号已由主会话清除。主会话 lead_recalc.py 11/11 项（清洗后）PASS。
- 门禁：check_disc exit 1、2 FAIL（C16 348/350、C16b 27 unpinned），C11 12 claims-none，C19/C20 绿、V657 未回退。
- 四件套：R14 2.443、台账 §1493、LEAD_LOCK ZZ、看板 R295E；开轮归档最老 2 段至 BOARD_ARCHIVE。CR 1081/337/137/0/2952 全绿，wx 备份加旧 sha/CR 断言加回读全过。证据 _r295e/EVIDENCE_R295E.md。未取得：0x5c152b 的 ebx 跨函数定义与容器运行期值，留后续静态或 win-main。
## R295G（2026-12-03）· 静态本体：0x5c152b 完整窗支配清零与分配写回消费边界

- Q1 H1：0x5c1470 入口至 0x5c152b 63 条，0x5c147e 33db xor ebx,ebx 支配两连 push ebx，实参 (0,0)，覆盖 R295E 的 30 条窗 UNKNOWN。
- Q2 H2：三体 0x5c5a30/0x477be0/0x5c5a80 各 27 条、call 0x7c8e17 后 894604 mov [esi+4],eax 三处齐全；同函数与一层 callee 读取 0，只证写回不证消费。
- free #1404 14轮273秒、#1405 55轮500秒（0.33 分钟 OVERTIME），deepseek #1406 13轮237秒；主会话 P1-P8 8/8 PASS。证据 _r295g/EVIDENCE_R295G.md。门禁 exit 1、2 FAIL（C16/C16b）不回填。

## R296H（2026-12-03）· 静态本体：+4 析构配对与四全局容器真入口簇
- Q1：0x5c5990 入口 0x5c5990 到首 ret 0x5c59d6 共 24 条，0x5c5993 读 [esi+4] 后经 push eax 于 0x5c59a8 call 0x7c8b3d，0x5c59b0 清零；第二 0x5c59cb 调用参数为 this；零直接入边，字段级配对成立但对象同一性未证。
- Q2：四全局引用 29/22/29/18 = 98；真入口簇 0x5d5ac0/0x5d5e10/0x5d5ed0，伪入口 0x5d5e73/0x5d6000 剔除；注册器 2 引用、工厂 0 引用，唯一注册 E8 0x52caf6。
- 子代理：free #1408 15轮303秒无 OVERTIME、#1409 40轮634秒 OVERTIME 2.57 分；deepseek #1410 42轮627秒 OVERTIME 2.45 分、15/15 PASS 并指出两处措辞缺陷；主会话 17/17 PASS。
- 四件套：R14 2.445、台账 §1495、LEAD_LOCK ABB、看板 R296H；开轮未达归档阈值（237 行）。CR 1081/337/137/0/2952 全绿，wx 备份 + 旧 sha/CR 断言 + 回读全过。证据 _r296h/EVIDENCE_R296H.md。门禁 exit 1、2 FAIL（C16/C16b）现态不回填；V657 未回退。
## R298（2026-12-03）· 静态本体：0x5c5990 虚表槽 0x7ee350 与容器初始化参数口径
- Q1：0x005c5990 在 PE 中仅 1 处（.rdata 0x7ee350，slot0）；0x7ee3b0 96B 无此指针，slot0=0x5c5940；H1 否证、跨虚表 H2 成立；E8/E9 入边 0。
- Q2：0x5d5f30/0x5d6130 真入口（16/1 入边）；计入 0x5d89f0 写 0xabfda4 后四写顺序与三已证入口一致；0x5d86d0 栈参 arg1 元素数、arg2 已有缓冲，分配需 arg1 非零且 arg2 零。
- 子代理：free #1412 18轮189秒、#1413 32轮227秒无 OVERTIME；deepseek #1414 35轮532秒 OVERTIME 0.87 分，7 PASS/1 REFUTED（B3）；主会话 25/25 PASS 加 B3/B1 复算。
- 四件套：R14 2.446、台账 §1496、LEAD_LOCK ABC、看板 R298；看板 246 行未达归档阈值。CR 1081/337/137/0/2952 全绿，wx 备份 + 旧 sha/CR 断言 + 回读全过。证据 _r298/EVIDENCE_R298.md。门禁 exit 1、2 FAIL（C16/C16b）不回填；V657 未回退。
