## 第 297 轮 R297Z 静态本体收口
四项 PAD 虚表槽级重合均为逐字节相同的共享实现，但四个 vptr 安装体区间互不相交，1392706 行中仅 0x49dbde 一处直接调用指向 0x49ecd0，其余三段零直调；四组类名、type descriptor、COL 与 RTTI 指针均不同，安装体字段写模板为两种。free #1657 13 轮、#1658 16 轮无 OVERTIME，主会话规则 D 复算全部关键数字。门禁/FACT_INDEX 未改，无动态、无整段 detail、无孤儿。证据 _r297/EVIDENCE_R297Z_STATIC.md。
## 第 297 轮 R298/R299 静态本体收口
0x5c5990 归 0x7ee350 虚表族而非 0x7ee3b0，跨虚表对象模型；0x5d86d0 双栈参、arg1 非零且 arg2 为零才分配，0x5d7d08 为空容器初始化。堆后端为 0x14 步长 16 项描述符表，审计订正 0xb78b8c 存零、0x7cf7bd 14 指令 43 字节；2832 个分配大小立即数无法静态映射容器类或虚表。free #1412/#1413/#1509/#1510 均无 OVERTIME，audit #1414 0.87 分、#1511 11.43 分 OVERTIME；主会话规则 D 46/46 PASS。门禁 rc=1 仍 C16/C16b 2 FAIL。证据 _r298/ 与 _r299/。
## 第 297 轮 R300 静态本体收口
0x5c5940 与 0x5c5990 分属虚表 0x7ee3b0 和 0x7ee350，分别对应 VectorClass 与 DynamicVectorClass（后者基类含前者），体字节仅两处 E8 位移不同，均无直接代码入边。0x7cf6b1 与 0x7cf77f 各仅一个直接调用者，0x7cf6d1 无直接调用者，两个调用体互不相交；HeapCreate 返回值写 0xb78b9c 后调用 0x7cf77f。free #1661 24 轮、#1662 19 次工具调用、audit #1663 24 轮无 OVERTIME；规则 D 39/39 PASS，审计元数据缺陷已复算订正。门禁 rc=1 不变，无动态、无整段 detail、无孤儿。证据 _r300/。
## 第 301 轮静态本体收口
INoticeSink 与 INoticeSource 两张虚表同用 0x4c9150 空实现但 RTTI 身份不同，间距 0x8；LoadProgressMgr 与 ProgressScreenClass 派生虚表分别改用 0x554400、0x643e80 自有槽体和自有 COL。free #1665 10 轮、#1666 30 轮有 OVERTIME、audit #1667 22 轮；规则 D 10/10 PASS，审计订正间距笔误。门禁/FACT_INDEX 未改，无动态、无整段 detail、无孤儿。证据 _r301/。
## 第 302 轮静态本体收口
六处 INotice 虚表指针写入均为唯一命中行；六个界体内零配套 COL 写入，四个 COL 地址在 1392706 行解码表中零提及、零立即数写、零 rel32 边，H2 成立。审计订正三处 ret 4 字节形态，主会话流式复算与边界复算全 PASS。free #1669 52 轮、#1670 23 轮成功，#1671 无终态。门禁/FACT_INDEX 未改，无动态、无整段 detail、无孤儿。证据 _r302/EVIDENCE_R302_FINAL.md。
## 第 302 轮收口订正
审计 #1671 终态为成功 46 轮，OVERTIME 15.37 分，CONFIRMED 零数字差异；此前无终态与 ret 订正说法源于中途草稿。最终 result.txt OVERALL PASS，Card A 三处 ret imm16 4 标注原已正确，主会话自哈希复算 MATCH。H2 结论不变。证据 _r302/EVIDENCE_R302_FINAL.md。
## R303 收口：setter 真实边界订正、描述符写而不读与审计超限

- 两问：0x7cf768 setter 与 0x7d0f45 比较器是否共享调用者；0x7cfe1c 描述符是否在同函数消费字段 0/4/0xc。H2/H2 成立。
- 0x7cf775 c3 是 jbe 跳过的提前退出 ret，setter 真实结尾 0x7cf77e；订正后 0 条直接 call 指向 setter，3 条指向比较器（0x7c9745/0x7daaba/0x7daae2），shared 0。
- 描述符窗口 53 条指令，字段 0x0/0x4/0xc 各 1 写 0 次写后读；0x7cfec8 mov eax,esi 交出。全局 0xb78b94=16、0xb78b98=13，窗口外再入 call 在 0x7cfbdf。
- free #1525 24轮271秒、#1526 31轮221秒（申请80，无 OVERTIME）；audit #1527 56/50轮536秒 [OVERTIME] truncated，AUDIT_FINAL PARTIAL 14/15，A2-range 标签 FAIL 由主会话 PE 字节复算订正。
- lead 复算 22/22 PASS，主会话本轮再次独立复算 PE 锚点、哈希、调用边和字段事件全部一致；无 gamemd 启动、无整段 detail、无孤儿。门禁/FACT_INDEX 未改。证据 _r303/EVIDENCE_R303.md。
## R304 静态本体：比较器三调用者守卫与 INotice 存储体直接入边

- 两问：0x7d0f45 三调用者是否共享守卫、0x7cfbdf 到 0x7cfe1c 再入是否唯一；六个 INotice 虚表指针写入体是否有直接 E8/E9 入边。H2/H2 成立。
- 三调用者守卫互不相同：0x7c9733 jae、0x7daaa4 je、0x7daad5 jge；再入唯一由 0x7cfbdd jne 控制。到 0x7d0f45 恰好 3 条 E8，到 0x7cfe1c 恰好 1 条。
- 六个 store 地址 0x410174/41017b/4101c2/4101c9/5be9bd/6cfe3c 的 rel32 入边全为 0，伪控 3 个也为 0；71545 条 E8/E9 中 71538 条位移与解码操作数零不符。
- free #1674 15轮231秒、#1675 31轮281秒、audit #1676 38轮437秒，均无 OVERTIME。审计 B2 报告 card B 对 0x5be9bd 体起点写作 0x5be9a5，实际 TSV 首行 0x5be9a7、前 ret 0x5be9a4；lead 规则 D 20/20 PASS 订正，判词不变。
- lead 单遍复算 36/36 PASS；无 gamemd 启动、无整段 detail、无取证孤儿；门禁/FACT_INDEX 未改。开局 165 行，追加后 173 行。证据 _r304/EVIDENCE_R304.md。
R297 | 2026-12-04 11:56:52 | 静态主攻收口：比较器 0x7d0f45 精确 3 个 E8 调用点 0x7c9745/0x7daaba/0x7daae2，三个不同门控判 H2；三个全局 0xB78B94/98/9C 在 .data BSS 尾，LE32 命中 16/13/17 全为代码引用，分布于 15 个 ret 界定体，判 H2。免费执行卡 1678 10 轮、1679 12 轮，审计 1680 13 轮，均无 OVERTIME；主会话规则 D 复算实质通过，线性指令总数争议值不采信；无 gamemd 启动、无整段 detail、无孤儿、门禁/FACT_INDEX 未改；开局 172 行，追加后 173 行。证据 _r297/EVIDENCE_R297.md。
R297AA | 2026-12-04 | 静态主攻收口：比较器 0x7d0f45 三调用点实参来源互异，H2；三个全局 0xB78B94/98/9C LE32 16/13/17、15 体 29 条 E8/E9 入边且角色混合，H2。免费执行 #1683 5 轮、#1684 15 轮，审计 #1685 29 轮 OVERTIME 16.52 分钟对 8 分钟、112 PASS 与 4 FAIL 判 REFUTED，失败项涉及实体标签、计数口径和证据节缺失；主会话规则 D 核心复算通过，无动态、无整段 detail、无孤儿、门禁/FACT_INDEX 未改。开局 173 行，追加后 174 行。证据 _r297aa/EVIDENCE_R297AA.md。
R297AB | 2026-12-04 | 静态主攻收口：比较器 0x7d0f45 的体 (0x7d0f44,0x7d107c] 有 125 条指令、312 字节、单一尾声和唯一 ret 后缀，H1；三个全局引用体 15 个、29 条边分为 24 真实入口 call 与 5 条体内 jump，4 体零入边、5 体零真实入口 call，H2。免费执行 #1687 13 轮、#1688 23 轮 OVERTIME 8.42 分钟，审计 #1689 23 轮 OVERTIME 11.2 分钟 119/119 PASS；主会话规则 D 26/26 PASS。无动态、无整段 detail、无孤儿、门禁/FACT_INDEX 未改。开局 174 行，追加后 175 行。证据 _r297ab/EVIDENCE_R297AB.md。
## R297AC 静态本体收口
0x6cfe26 的 65 行窗口不是函数入口：PE 与 TSV 均显示 0x6cfe19 为 ret，执行卡所称 TSV 缺行经主会话复算否证，ret 界体 (0x6cfe19,0x6d024d] 共 395 行 1076 字节，判 H2。四个零解码 E8/E9 入边体在 27342 条间接 call/jmp 与 .rdata dword 检查中无静态可解析入口，判 H2。免费执行 #1691 与 #1692，主会话规则 D 36/36 PASS；无 gamemd 启动、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r297ac/EVIDENCE_R297AC.md。

R297AC 终态订正：1691 成功 7 轮 278 秒无 OVERTIME，1692 失败 0 轮 938 秒 OVERTIME 15.63 分代码 143；最终卡 B 产物 3743 字节 sha256 5e5821fe2ff506314fc2198ff85b402d8481ffce5d98693f0acaab511ae707e0，规则 D 改为读取 INDIRECT_ROWS_TOTAL 后 36/36 PASS，无孤儿。

R297AC 审计收口：#1693 审计 26 轮 322 秒无 OVERTIME，REFUTED 98/101；三项 Card A 账面错误经主会话 9/9 PASS 复算，H2 判词不变。

## R297AD 静态本体收口
0x6cfe20-0x6d024d 三处 vt-store 由 esi=ecx 与 edi=esi+0x5518 同根 THIS，body 内三次 E8 且零 allocator 调用，判单个多重继承实例构造 H1。0x7d3374 体 54 行、唯一 ret 0x7d33fc、五次 E8 加一次 FF15，到 installer 零边、零 vt 与三全局写，仅 0x7d33c3 读 0xb78b9c，判非 producer H2。免费执行 #1696/#1697，审计 #1698 CONFIRMED 52/52；主会话规则 D 49/49 PASS。无 gamemd 启动、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。开局 181 行，追加后 182 行。证据 _r297ad/EVIDENCE_R297AD.md。


## R297AE 静态本体收口
安装器三 callee：0x6a4e60 53 行 ret 0x6a4f10、0x4a2350 9 行 ret 0x4a2365 均只写 ecx 派生基址且零 allocator；0x637060 两行 mov dword ptr [0xac4b80],ecx 后 ret，判全局发布 H2，不改同根 THIS 构造结论。三个 vt 地址 0x7e1fbc/0x7edfac/0x7edfb4 各有 installer 体一条立即数写边，判 H1；正负 4096 字节窗口零有效 COL、零共享 RTTI，多重继承未由 RTTI 证实。免费执行 #1700 14 轮 295 秒、#1701 8 轮 243 秒，审计 #1702 24 轮 307 秒 CONFIRMED 47/47；主会话规则 D 43/43 PASS。开局 184 行，追加后 188 行。无 gamemd 启动、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r297ae/EVIDENCE_R297AE.md。

## R297AF 静态本体收口
0xac4b80 全表 1 写 2 读，两个读体门控后无 0x5518 与三 vt 字段访问，判 H2 发布槽。六个外部 vt 写点仅 0x5be9a5-0x5be9da 具备 V1/V2/V3 与 0x5518/0x0 布局，其余三体只写小布局 V1，判 H2。免费执行 #1704 未回收、#1705 454 行，审计 #1706 25 行，主会话规则 D 41/41 PASS；无 gamemd 启动、无整段 detail、无取证孤儿，门禁/FACT_INDEX 未改。开局 188 行，追加后 191 行。证据 _r297af/EVIDENCE_R297AF.md。

## R297AG 静态本体收口
0x5be9b0 作为三虚表体首条真实指令，在 0x5be0a8 有一条精确 E8 调用边，0x5be9a5 零边。被调用的 0x6a4f20 从传入 ecx 取得 edi，8 条直接 E8 调用、零 allocator/heap import、11 条 ecx 派生内存写、eax=edi 返回，H2 原地初始化传入对象而非新建对象。
0xac4b80 两个读体仅将全局 ecx 用于 mov edx,[ecx] 后间接调用，事件号 0x11c7/0x11c8；0x750920/0x4c66c0/0x6521c0 均在全局加载前且零写回，H2 消息准备；缓存与事件标志语义标签静态未决。免费执行 #1708 16 轮 OVERTIME 12.18 分、#1709 8 轮，审计 #1710 3 轮 PASS，主会话规则 D 36/36 PASS。无 gamemd 启动、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。开局 191 行，追加后 195 行。证据 _r297ag/EVIDENCE_R297AG.md。
R297AH static main attack close. 0x5be0a8 call 0x5be9b0 sits in a 625-row ret-bounded body 0x5bdf68-0x5be6bf, zero exact E8/E9 in-edges to body start or site, 58 calls split 30 E8 and 28 FF plus 37 based writes, H2 larger setup path not dispatcher. Event ids 0x11c7 and 0x11c8 use cmp/jne chain at 0x6d1774 and 0x6d17b1 indexing table 0xb0c1c0 stride 0x60 calling 0x723ea0 and 0x723eb0; zero .rdata dword hits, H2 no static table. Free executors 1712 16 turns 223 sec, 1713 18 turns 205 sec, no overtime; lead rule D 40/40 PASS. No dynamic, no whole-text detail, no orphan, gates and FACT_INDEX untouched. Evidence _r297ah/EVIDENCE_R297AH.md.
R297AI static main attack close. 0x723ea0 and 0x723eb0 are three-instruction tail stubs writing 1 or 0 to [ecx+0x2d] then jumping through [eax+0x48], each with one memory write and zero direct calls; exact E8/E9 in-edges are 10 and 9 including 0x6d17a7 and 0x6d17e5, fake targets zero, 0x6d1770/0x6d0a20 zero direct edges. Three vtables 0x7e195c/0x7edfac/0x7f108c share slot 0=0x6d1770 and slot +0x48=0x6d0a20 with TSV and raw dword hits 4/2/1. Free executor 1715 28 turns 222 sec, 1716 15 turns 657 sec with OVERTIME note; lead non-stack +0x2d census 34 rows in 30 bodies, rule D 90/90 PASS. No dynamic, no whole-text detail, no orphan, gates and FACT_INDEX untouched. Evidence _r297ai/EVIDENCE_R297AI.md.
R297AK · 静态主攻收口：复算 34 个非栈 +0x2d 写跨 30 个 ret 界体，宽口径 writer-vptr 耦合 18/30，窄口径两薄壳调用者对三张共享表命中 0。免费执行 #1722 51 轮 684 秒 [OVERTIME]、#1723 26 轮 265 秒，审计 #1724 40 轮 435 秒；主会话规则 D 37/37 PASS，审计五断言复算确认。无动态、无整段 detail、无孤儿，门禁与 FACT_INDEX 未改。证据 _r297ak/EVIDENCE_R297AK.md。


## R297AL 静态本体收口
0xb0cc1c 唯一直接写为 0x6d0081 的 a31cccb000，另有五读；写者体 0x6cfe20-0x6d024d 精确 E8 入边仅 0x692293，写点零直接边。0xb0cb78 共 21 行，语义索引写 1、读 14、地址装载 6；0x6cfd20 两条 E8 入边、0x6cfd30 零入边，但另有 0x6cfd40/0x6cfd60 与非平凡引用体，判 H2。免费执行 #1726 17 轮 380 秒、#1727 21 轮 316 秒，审计 #1728 15 轮 255 秒 CONFIRMED，无 OVERTIME；主会话规则 D 40/40 PASS，订正体 394 行为 389 行、1069 字节为 1070 字节。无动态、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r297al/EVIDENCE_R297AL.md。

R297AM 静态主攻收口：0xb0cc1c 五读体共享 0xb0cb78 与 0xb0c1c0 索引公式，但到 0x6d1770/0x6d17b1 的精确 E8/E9 入边为零，rel8 与顺延不计入，判 H2。0x7e195c/0x7edfac/0x7f108c 七处立即数写分五种目的形式、七个 ret 界体，主会话口径入边为 0,0,1,1,1,1,1，判非同族 H2。免费执行 #1730 21 轮 392 秒无 OVERTIME、#1731 33 轮 526 秒带 OVERTIME，审计 #1732 32 轮 526 秒带 OVERTIME 且因卡片标签错误 REFUTED；主会话规则 D 订正后 31/31 PASS。无动态、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r297am/EVIDENCE_R297AM.md。

R297AN 静态主攻收口：五个槽 0 写体的精确 E8 源体调用前均无 vtable 字面量写，判非同族 H2；0x6d1779 的 rel8 jne 构成进入 0x6d17b1 的唯一跨体解码边，rel32 E8/E9 入边仍为零。免费执行 #1734 28 轮带 OVERTIME、#1735 15 轮，审计 #1736 20 轮；主会话规则 D 28/28 PASS。无动态、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r297an/EVIDENCE_R297AN.md。
R297AO | static | store bases are this plus 0x5518 at 0x5bda68/0x5be0b4/0x6922cb; three distinct E8 writers; dispatch pair has one cross-body jne from 0x6d1779; rule D 28/28 PASS; 1738 21 turns no OT, 1739 61 turns OT failed, 1740 11 turns no OT; evidence _r297ao/EVIDENCE_R297AO.md
R297AP | static | three writer E8 sources 0x40d195/0x67e870/0x5bda43, last inside first writer; dispatch pair one cross-body jne 0x6d1779 under both conventions; rule D 17/17 PASS, audit 10/10 PASS; 1742 16 turns no OT, 1743 6 turns no OT, 1744 15 turns no OT; evidence _r297ap/EVIDENCE_R297AP.md
R297AQ | static | external writer callers 0x40d195/0x67e870 both load ECX=0x87f7e8 with zero allocator calls and zero vptr writes; dispatch pair still has one cross-body jne 0x6d1779; rule D 28/28 PASS, audit 9/9 PASS; 1746 33 turns OT, 1747 14 turns no OT, 1748 12 turns no OT; evidence _r297aq/EVIDENCE_R297AQ.md
R297AR | static | callee 0x7c978a H2 generic helper (8-insn body, 336 E8 in-edges); static 0x87f7e8 restrained H1 zero-fill global object storage (3691 mov ecx imm, one MouseClass vptr write at 0x40d1b2, 2 deref reads); rule D 18/18 PASS, audit 10/10 PASS; 1750 33 turns OT, 1751 38 turns no OT, 1752 20 turns no OT; evidence _r297ar/EVIDENCE_R297AR.md
R297AS | static | helper 0x7c970c H2 generic (37-row body, 5 out-edges, 1 E8 in-edge); 0x87f7e8 deref reads at 0x429331/0x6933a4 are same MouseClass vptr cell as 0x40d1b2 write, not separate container; 7 listed 0x67e870 callers zero vtable stores and zero 0x5518 writes; rule D 49/49 PASS; dispatch refused for low memory, main session executed both items; evidence _r297as/EVIDENCE_R297AS.md
R300 | static | five 0x7c970c outgoing targets are generic helpers with zero allocator or vtable writes; all 16 references to 0xb78bc0 and 0xb78bbc are in the 0x7c970c and 0x7cbec1 family, none in 0x7d107d or 0x7d0f45; free cards 1755 and 1756 H2, lead rule D 52/52 PASS; R298/R299 pending four-piece close also landed; evidence _r300/EVIDENCE_R300.md

## R297FN · 静态本体：容量测试与辅助族游标状态
- 两问：0x7cf7bd 是否分配辅助、0x7cf7e8 是否实际分配侧写体；0xb78bc0/0xb78bbc 五写是否堆游标根。判据为严格体内调用、全局写、vtable 与 0x5518 模式，以及 E8 入边与全局引用体归属。
- 结论：0x7cf7bd H2 只读容量测试（14 行 43 字节，零调用零全局写），0x7cf7e8 含 HeapFree 与三处游标写回；三个容量测试调用体两续分配写体、一走 HeapSize。五处全局写 H2 辅助族 base/end 暂存，零 allocator 导入与零 0x5518，唯一入边来自包装体 0x7c978e。
- 免费 #1758 15 轮、#1759 核心结果、审计 #1760 36/36 PASS，主会话 33/33 与 18/18 PASS；无启动、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r297fn/EVIDENCE_R297FN.md。

## R298FN2 · 静态本体：通用 memcpy 辅助与反向游标消费者
- 两问：0x7ca090 是否 memcpy 式搬移辅助；0x7cbe1c 是否 0xb78bc0/0xb78bbc 游标对的写者或转发者。判据为 rep movsd、allocator 导入、vtable/0x5518、精确 E8 入边与全局读写分类。
- 结论：0x7ca090 严格体 113 行 351 字节，四处 rep movsd 且零 allocator 与零虚表，188 条入边含 0x7cfad6，判 H1 通用 memcpy。0x7cbe1c 严格体 48 行 147 字节，三次读游标零写入，四条入边且无转发，判 H2 只读消费者。
- 免费 #1762 21 轮、#1763 6 轮，审计 #1764 9/9 PASS、27 轮交付、主会跨查 11/11 PASS；主会计 23/23 PASS 与第二套字节正则复算一致；无启动、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r298/EVIDENCE_R298FN2.md。

## R299FN · 静态本体：进程生命周期导入、RTTI 载荷与通用辅助体
- 两问：0x7cbe1c 的两个 IAT thunk 是否 GetProcAddress；四个立即数是否可打印符号名；0x7cbec1/0x7cbeca/0x7cbed3 与四条入边是否构成游标辅助族或注册函数。
- 结论：0x7e11a4 与 0x7e11b0 分别是 GetCurrentProcess 与 TerminateProcess，四个立即数为 .data RTTI 类名表；三个 helper 零游标引用，四条入边为四个参数转发包装桩且绝对 store 为零，均判 H2。
- 免费 #1766 11 轮、#1767 14 轮，审计 #1768 18 轮带 OVERTIME 12.85/8 分钟且 17/17 PASS，主会复算 34/34 PASS；无启动、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r299/EVIDENCE_R299FN.md。

## R300R3 · 静态本体：0x7c970c 插入路径与包装参数路由
- 两问：0x7c970c 是否为定长 dword 数组插入体；四个包装是否用不同参数路由。判据为全局写、存储源、压栈三元组与原始 rel32。
- 结论：严格体 37 行 126 字节；容量足够路径不调用 0x7d0f45，零返回路径无存储与无 end 递增，非零扩容才更新 start/end；包装第三推入不统一。判 H2。
- 免费 #1770 17 轮、#1771 7 轮，审计 #1772 20 轮 C1 到 C5 全 PASS 且无 OVERTIME；主会复算 40/40 PASS、审计复算 10/10 PASS；无启动、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r300_r3/EVIDENCE_R300_R3.md。

## R300FN · 静态本体：数组界全局引用全景与包装调用拓扑
- 两问：除 0x7c970c 与 0x7cbe1c 外是否仍有数组界全局引用者；四个包装桩是否共享单一调用体并共喂同一数组。判据为精确令牌全语料普查、ret 有界体归类、原始 E8 rel32 入边与调用体全局引用。
- 结论：新见相邻体 0x7c979c..0x7c97ca 含四处全局引用，两写两读均为寄存器值而非代码指针立即数；包装入边 8、3、0、0 且分属互异调用体，判 H2；共喂同一数组静态未决。
- 免费 #1774 19 轮、#1775 44 轮，审计 #1776 17 轮 C1 到 C5 全 PASS 且无 OVERTIME；主会复算 44/44 PASS、审计复算 20/20 PASS；无启动、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r300fn/EVIDENCE_R300FN.md。


## R300G · 静态本体：数组重置体与包装调用体参数来源
- 两问：0x7c979c..0x7c97ca 是否为第二插入路径；11 个包装调用者是否传同一对象句柄并共喂同一数组。判据为严格体原始字节、rel8/rel32 解码、第三参数定义者、全局命中与直接边计数。
- 结论：0x7c97a9 写入 0x7c9430 返回值、0x7c97ae 非零才跳、0x7c97c5 把 end 设为 base，判 H2 重置或空数组初始化；11 调用体第三参数来源互异且对数组全局零命中，判 H2 共享数组未证实。
- 免费执行 #1778 38 轮、#1779 28 轮，审计 #1780 13 轮 C1 到 C5 全 PASS 且无 OVERTIME 注记；主会话规则 D 89/89 PASS 与审计复算 24/24 PASS，并订正 rel32 偏移。无启动、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r300g/EVIDENCE_R300G.md。


## R300H · 静态本体：分配包装体与失败路径报告
- 两问：0x7c9430 是否为全局支持的分配包装并共享单一上游源；0x7cd917 是错误报告还是清理路径，间接槽 0x87c2a0 是何性质。判据为首 ret 体原始字节与栈布局、全局操作数普查、E8 入边与调用体来源、严格体数组全局写入、PE 段表与导入表解析。
- 结论：0x7c9430 是 6 行 18 字节有界分配包装，但全局 0xb782c4 不是容量参数，54 调用者来源互异，判 H2；0x7cd917 是 10 行 37 字节失败路径报告体、零数组写入，0x87c2a0 原始指向报告包装且不在 372 导入槽中，判 H1，不断言运行期身份。
- 免费执行 #1782 13 轮带 OVERTIME 10.22 对 8 分钟、#1783 36 轮无 OVERTIME，审计 #1784 34 轮带 OVERTIME 8.23 对 8 分钟且 C1 到 C5 全 PASS；主会话规则 D 42/42 PASS。无启动、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r300h/EVIDENCE_R300H.md。


## R301I · 静态本体：全局比较与有界分配链
- 两问：0x7d1059 与 0x7d33d5 两处比较是否证明共享 0xb782c4 容量状态；0x7c9442 与 0x7c946e 是否为有界分配重试与多独立调用者分配器。判据为原始字节与操作数普查、严格体直接 E8 边、栈参数与返回传播、E8 入边计数。
- 结论：两比较字节相同且都读 0xb782c4，但只有 0x7d1059 所在体直接调 0x7c9430，0x7d33d5 所在体走导入槽，共享的是 0x7d06e8 标志回调门，判 H2；0x7c9442 确为有界分配重试体，0x7c946e 为分配体但唯一调用者来自 0x7c9442 自身，数组元素用途无字节证据，判 H2。
- 免费执行 #1786 25 轮、#1787 14 轮无 OVERTIME，审计 #1788 5 轮带 OVERTIME 8.55 对 8 分钟且 C1 到 C5 全 PASS；主会话规则 D 29/29 PASS。无启动、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r301i/EVIDENCE_R301I.md。


## R300J · 静态本体：标志回调门与第二分配调用者
- 两问：四个 0xb782c8 操作数是否同属一个只读共享 gate 体；0x7c8e1d 是否是 0x7c9442 的第二独立消费者。判据为 ret 字节扫描、严格体逐行解码、全局读写分类与原始 rel32 入边普查。
- 结论：四个操作数跨三个 ret 段且 0x7d06d2 为写入，gate 体唯一间接调用 eax 由全局装入，判 H2；0x7c8e1d 为 6 行 14 字节薄桩，调用后零 eax 使用与零索引存储，判 H2。
- 免费执行 1790 25 轮带 OVERTIME 9.28 对 8 分钟、1791 16 轮无 OVERTIME，审计 1792 14 轮 C1 到 C6 全 PASS；主会话规则 D 45/45 PASS。无启动、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r300j/EVIDENCE_R300J.md。

## R300K · 静态本体：回调槽安装器与分发调用协议
- 两问：0x7d06be 是否为受临界区保护的 0xb782c8 回调槽安装器；三个 0x7d06e8 调用点是否共享注册协议且 0x7c8e17 是否保存返回指针。判词 H2/H2。
- 安装器两次压入索引 9，0x87c2a8 四处精确引用，三个 IAT 解析为 KERNEL32 临界区函数；旧值入 esi、新值写 0xb782c8、旧值返回。三调用点压栈形状分别为两条 [esp+4]、单条 esi、单条 esi；转发桩严格体零返回指针消费。
- 免费 #1794 10 轮、#1795 36 轮无 OVERTIME，审计 #1796 10 轮且 wait 600 秒前台超时；主会 65/65 PASS、审计缺陷复算 5/5 PASS；无启动、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r300k/EVIDENCE_R300K.md。

## R300L · 静态本体：安装器可达性与索引 9 锁助手
- 两问：0x7d06be 是否有静态指针物化加间接调用配对；三个 0x7d06e8 调用者是否属分配或上报子系统且索引 9 是否与 0xb782c8 同槽。判词 H2/H2。
- token 7d06be 零命中、E8/E9 入边零、伪 7d06bf 零命中；三调用者严格体零 vtable 写入，其中两体 IAT 解析为 KERNEL32 HeapAlloc 与 HeapReAlloc。0x87c2a8 四处命中均在锁助手体，零同体 00b782c8、零前置 push 9。
- 免费 #1798 44 轮、#1799 17 轮无 OVERTIME，审计 #1800 11 轮 C1 至 C5 全 PASS；主会 76/76 PASS；无启动、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r300l/EVIDENCE_R300L.md。
## R300M · 静态本体：回调槽消费者与可变槽索引
- 两问：0xb782c8 是否有同体物化加间接调用配对；锁助手 0x7cd9f5 与 0x7cda56 是否仅服务固定索引 9。判词 H2/H1。
- 精确 token 四处；7d06ca 被 pop esi 覆盖，7d06e2 立即 ret，7d06f5 call eax 位于另一个严格体，零同体配对。锁助手直达调用 126 处，最终前置立即数 9 为 15、非 9 为 104、不可恢复 7，助手体以 eax 作 0x87c2a8 缩放索引。
- 免费 #1804 25 轮带 OVERTIME 12.1 分钟、#1805 33 轮无 OVERTIME，审计 #1806 37 轮 C1 至 C5 全 PASS；主会 27/27 PASS、审计复算 16/16 PASS。无启动、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r300m/EVIDENCE_R300M.md。
## R300N · 静态本体：回调消费者调用协议与非 9 立即数分组
- 两问：0x7d06e8 三调用者是否共享实参和返回消费与签名；非 9 立即数锁助手调用是否按分组共享虚表或分配签名。判词 H2/H2。
- 三处调用后均 test eax,eax，但 0x7c9461 压 [esp+4]、另两处压 esi；严格体虚表写入 0/3、堆 IAT 调用 0/2/1。锁助手 126 处按八行回看为 9:15、非 9:100、不可恢复 11（订正上一轮 104/7，十四个非零桶一致）；非 9 分组零签名。
- 免费 #1808 5 轮、#1809 20 轮，重复路径 #1811 6 轮、#1812 40 轮；审计 #1810 24 轮、#1813 13 轮报 PARTIAL（B4 自哈希、C2 evidence.py），自哈希备份修复后主会 22/22 PASS。无启动、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r300n/EVIDENCE_R300N.md。
## R300O · 静态本体：调用者入参来源与不可恢复站点定性
- 两问：0x7c9461 压入的 [esp+4] 是否为未修改入参；锁助手 11 个不可恢复站点是否由体内寄存器派生解释。判词 H2/H1。
- 三条 CFG 路径在 0x7c945d 压栈前栈深均为零且体内无 E+4 写入，判入口参数；另两处 esi 为体内物化。11 站分类 a=0 b=11 c=0：eax 经界限检查与算术、edi/ebx 来自体内载入或 pop 或 mov 常量。
- 免费 #1815 3 轮、#1816 18 轮，审计 #1817 11 轮，均无 OVERTIME；审计 C1 至 C9 全 PASS，主会 26/26 PASS。无启动、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r300o/EVIDENCE_R300O.md。
## R300P · 静态本体：上游入参来源与 0x87bf50 区间结构
- 两问：0x7c9442 两调用者传未改写入参还是体内物化；0x87bf50..0x87c1b0 是否有静态重复表。判词 H2/H2。
- 0x7c9430 体与 0x7c8e17 体均在深度 4 压 [esp+8] 等于入口 [esp+4]，调用时深度 8；0x87bf50 区间 20 个 stride dword 仅首槽非零，0x260 跨度 13 个非零字节。
- 免费 #1819 8 轮、#1820 1 轮带 OVERTIME 12.27 分钟、审计 #1821 18 轮；审计 C1 至 C10 全 PASS，主会 31/31 PASS。无启动、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r300p/EVIDENCE_R300P.md。
## R300 · 静态本体：0x87bf50 循环相位与 0x7c9442 上游标量
- 两问：0x7cb390 与 0x87bf60 循环填同一数组还是两个结构；0x7c8e17/0x7c9430 未改写入口 [esp+4] 是索引还是对象指针。判词 H1/H3 限定。
- Loop A 发布 20 个对象地址，Loop B 写前三个对象 +0x10；dispatcher 0x1c..0x2f 含端点，0x87c1d0 为 sentinel。0x7c9442 将上游字节数标量交给 0x87c584 阈值分发，非索引非对象指针。
- 免费 #1823 5 轮、#1824 26 轮均无 OVERTIME；主会话复算 33/33 PASS，两份旧摘要残留已备份校正。无启动、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r300/EVIDENCE_R300.md。
## 第 300 轮 · R300Q 静态本体：表全局语义与 vptr 写者协议
- 两问：0xb78bc4 与 0xb78a80 是同一数组还是可变表指针加独立行表；192 个 C7 vptr 字面量写者是否共享 0x87c2a8 锁助手协议体。判词 H1/H2。
- 0xb78bc4 19 引用含两处 a3c48bb700 store 由分配返回值驱动，Loop A 发布 20 对象地址；0xb78a80 38 引用为独立行表，两者相差 0x144 且均为 BSS 无 PE 字节。192 写者目标与立即数在对象数组范围均 0，五个样本 body 均无 0x87c2a8 引用。
- 免费 #1828 10 轮、#1827 6 轮无 OVERTIME，审计 #1829 25 轮带 OVERTIME 8.4 分钟；主会话复算 43/43 PASS、审计复算 13/13 PASS。无启动、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r300q/EVIDENCE_R300Q.md。
## R301 · 静态本体：分配器调用链与行表布局
- 开局两问：0x7cb365/0x7cb37e 是否分配 20 项对象地址表；0xb78a80 是否能静态恢复 0x480 行与 9-dword 子记录。
- 实测 0x7cb35f 与 0x7cb378 调 0x7d3374，返回写入 0xb78bc4 后跳转 0x7cb390；循环写 20 个 stride-0x20 值 0x87bf50..0x87c1b0。分配器零虚表写入，判通用字节缓冲分配器。
- 实测 0x7d316d push 0x480、0x7d3172 调 0x7c9430、0x7d3186 写 0xb78a80；0x480/0x24=32、0x24/4=9，静态布局成立，运行期值不推断。
- C7 区间命中零保留；历史 192 未复现，主会 542、审计 502、原始 503 三口径并列。执行 1831 35 轮、1832 20 轮，审计 1833 13 轮，无 OVERTIME。证据 _r301/EVIDENCE_R301.md。
## R307A · 静态本体：C7 写者口径与对象表外部读者
- 两问：542/502/503 三个 C7 写者计数是否为判据差异，重复目的族是否有严格体安装协议；四个命名站点是否读取 0xb78bc4 的 20 项地址表。
- 主会规则 D 12/12 PASS。P1 542 与历史 192 均可在明确判据下复现，192 为 c7 加立即数在区间口径，早前不可复现表述据此收窄；502/503 仍无对应判据。0x87bf50..0x87c1d0 零命中保留。七个重复目的族严格体无 87c2a8、无指针区间立即数，安装协议判 H2。
- 0x7d2dc3 0x7d2e42 0x7d3419 0x7d57d8 均判 H1，读取 20 项 dword 地址表，表步长 4、对象步长 0x20，0x7d3419 有 cmp edi 0x14。不推运行期值。
- 执行 1835 41 轮带 OVERTIME 12.28 分钟、1836 25 轮无 OVERTIME，审计 1837 63 轮带 OVERTIME 8.45 分钟，C1 REFUTED、C2 至 C5 PASS。证据 _r307a/EVIDENCE_R307A.md。
## R307B · 静态本体：0xb78bc4 读者字段口径与 0x87c2a8 伴随表
- 两问：17 个 0xb78bc4 读者是否共享单一字段访问画像；0x87c2a8 是否与 0x87bf50 的 20 个 stride-0x20 对象共享索引域。
- 主会规则 D 60 项复算 + 调用方补充 PASS。Q1 判 H2：没有过半画像，+0x0c 在 12/17 站点复现，共同 0x20 布局成立但访问序列不统一；执行 1839 与审计 Q1 DIVERGENT 一致。
- Q2 判 H1：0x7cb42c cmp eax 0x14、0x7cb431 add eax 0x1c、0x7cb435 call 0x7cd9f5，以及 0x7cb44f..0x7cb468 把对象 VA 映射为 ((va-0x87bf50)>>5)+0x1c；0x7cd989 循环覆盖 0x87c2a8..0x87c368 共 48 项。严格体本身无共现，故只作细化不作反驳。
- 免费执行 1839 16 轮、1840 35 轮；审计 1841 Q1 DIVERGENT、Q2 SHARED_INDEX_DOMAIN。无启动、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r307b/EVIDENCE_R307B.md。
- 轮末修正：harness wait 权威轮次为 1839 30 轮无 OVERTIME、1840 36 轮 OVERTIME 10.78 分钟（预算 8 分钟）、1841 39 轮无 OVERTIME 且 AUDIT.md 两问均 AGREEMENT；执行卡自报轮次作废，H2/H1 结论不变。
## R308 · 静态本体：accessor 调用链与 +0x10 字段写入
- 两问：四个对象到数组 accessor 的调用方是否建立从 0xb78bc4 到 0x87c2a8 的静态数据流；0x20 字节对象 +0x10 字段是否有单一主导写入画像。
- 主会单次流式复算：22 个直接调用，0x7cb416 零调用者，0x7cb428 四个，0x7cb44b 十四个，0x7cb47a 四个；六站点直接从 0xb78bc4 表槽取参数。Q1 判 H1。
- Q2 判 H2：严格可证明归因仅 0x7d2e4e 一处 or [edi+0x10], 0xffffffff，审计 442、主会窄判据 0，三者为判据差异不合并。
- 免费执行 1843 22 轮无 OVERTIME、1844 55 轮 OVERTIME 16.95 分钟；审计 1845 34 轮 OVERTIME 9.03 分钟，Q1 AGREE、Q2 UNVERIFIED。证据 _r308/EVIDENCE_R308.md。
## R309 · 静态本体：0x87c2a8 保留槽与惰性初始化写入
- 两问：48 项 0x87c2a8 数组是否有四个保留槽且循环排除集等于循环后入栈集；惰性初始化体是否唯一写者且读者限于四函数。旧待办把 0x7e11e4/e8/ec 当代码地址，实测为零解码行，改判为间接调用槽全局。
- 主会规则 D：0x7cd989 严格体 34 行，0x7cd99c 至 0x7cd9b4 排除 0x87c2ec、dc、cc、ac，0x7cd9d2 至 0x7cd9ea 以同一 callee 入栈同一四槽，索引 1、9、13、17，Q1 判 H1。
- 主会规则 D：唯一数组写入 0x7cda38 mov [esi], edi；地址级读者 0x7cd991、0x7cd9fc、0x7cda04、0x7cda5c，函数级读者四函数，Q2 判 H1。Card B 的 H2 来自目的操作数判据漏掉寄存器基址写入，其自身 PE 锚点含 893e，按判据差异记录不采信。
- 免费执行 1847 判 H1、1848 自报 H2 但结果与自身 PE 锚点矛盾，审计 1849 Q1 AGREE、Q2 按证据主体 AGREE 且独立复现唯一写者；主会按公开判据取 H1/H1。三哈希、正反控与 PE 锚点复现。无启动、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r309/EVIDENCE_R309.md。
## R310 · 静态本体：生命周期包装链与保留槽目标判定
- 两问：0x7cd960 与 0x7cd989 是否属于同一生命周期链；四保留槽 dword 是否标识对象 +0x50 安装的第二张表。
- 规则 D：直接 call xref 各为一，0x7d1386 写并压入 0x87c7a8，调用 0x7d13f8 安装 0x87cb20 到 +0x50；0x7d13da 调 walker 后读并清同一哨兵，判 Q1 H1。
- 四槽值 0x00b78238、0x00b78268、0x00b78280、0x00b78250 的解码操作数命中为零；0x87cb20 仅三处引用 0x7d13fc、0x7d14ed、0x7d4888，按身份判据 Q2 H2。
- 免费执行 1851、1852，审计 1853，全部成功无超时；审计订正 Card A 的 0x7d140b 调用者为 18 非 14，主会复算支持订正。三哈希、PE 字节与正反控复现；无启动、无整段 detail、无门禁变更。证据 _r310/EVIDENCE_R310.md。
## R311 · 静态本体：0x7d140b 调用者分族与 0x7d1472 哨兵析构体
- 两问：18 个 0x7d140b 直接调用者是否单一生命周期家族；零直接 xref 的 0x7d1472 是否静态接入 0x87c7a8 生命周期。判词 H2/H1。
- 规则 D：18 条直接 call xref 落在 16 个 enclosing start，只 0x7d482c 严格体内有 0x87cb20 与 +0x50 写入；四个争议调用点 0x7c9cce、0x7cb49d、0x7cb4aa、0x7cb915 均真且属 other。
- 规则 D：0x7d1472 严格体 62 行，零 call/jmp xref；入口读 0x87c7a8，0x7d1504 压同一哨兵后经 [0x7e12ac] 间接调用，0x7d148a 经 [0x7e12b8]，0x7d14ea 载入 +0x50 后 0x7d14ed 比较 0x87cb20。相邻载入比较判据与 .rdata 指针表 N_A 已记录。
- 免费执行 1855 10 轮 4.12 分钟、1856 12 轮 2.95 分钟（等待预算 1 分钟均标 OVERTIME），审计 1857 25 轮 3.58 分钟无 OVERTIME；A1、A2、B1、B2 全 PASS，主会先复算后读审计。三哈希、1392706 行、PE 锚点与正反控复现。
- 已归档最早两段到 BOARD_ARCHIVE，看板 249+1=250 行，CR=0；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r311/EVIDENCE_R311.md。
## R312 · 静态本体：间接槽可达性与 +0x50 写时复制
- 两问：0x7d1472 是否经 0x7e12ac 与 0x7e12b8 间接槽表取得额外静态可达性；0x7d482c 是否是 0x87cb20 表的写时复制安装。判词 H2/H1。
- 规则 D：0x7d1472 直接 call 与 jmp 均 0；0x7dcec2 与 0x7dceda 实测为 jmp dword ptr [0x7e12ac] 与 [0x7e12b8]，两槽八个 dword 为 0x410d58 至 0x410dc0，无 0x7d1472。
- 规则 D：0x7d488d 比较 [esi+0x50] 与 0x87cb20，0x7c9430 分配、0x7d48a0 覆盖 +0x50，0x7d48b1 以旧表为参数调用 0x7d0a20；0x7d14f2 je 0x7d14fb 跳过 0x7d14f4 free。
- 免费执行 #1859 16 轮 9.28 分 OVERTIME、#1860 20 轮 6.70 分无超时，审计 #1861 的行数与 je 目标判词被主会话复算订正；三哈希、1392706 行、PE 锚点与正反控复现。
- 已归档最早两段；看板 239+1=240 行，CR=0。无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r312/EVIDENCE_R312.md。


## R313 · 静态本体：0x7d0a20 拷贝引擎与 +0x50 私有表来源
- 两问：0x7d0a20 是否把旧共享表 0x87cb20 复制进新私有表；+0x50 私有表的来源与 0x7d140b 的身份。判词 H1/H1。
- 规则 D：0x7d0a20 严格体 121 行、四个 rep movsd，[ebp+8]=目标、[ebp+0xc]=源、[ebp+0x10]=字节数；0x7d48a9/af/b0 三个压栈将 0x87cb20 与 [0x87cba0] 送给新表，证写时复制。
- 规则 D：0x7d140b 严格体 38 行，IAT 解析出 TlsGetValue/TlsSetValue/GetCurrentThreadId；0x87c7a8 是 TLS 槽，+0x50 由 0x7c9430 在 0x7d4898 独立分配，访问器内零 vtable 写。
- 免费执行 #1863 13 轮 2.73 分、#1864 18 轮 7.65 分均无超时；审计 #1865 61 轮 8.2 分 max_turns 失败带 OVERTIME，四处判词反转由主会话规则 D 订正，七项控制全 PASS。三哈希、1392706 行、21 个 PE 锚点复现。
- 看板 247+1=248 行，CR=0；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r313/EVIDENCE_R313.md。


## R314 · 静态本体：间接槽身份与 0x7d4b92 查表
- 两问：0x410dae 等七个 dword 是否解析为导入名且与 0x7d141b 配对；0x7d4b92 是否在 +0x50 私有表上操作且两个调用点都属 0x7d482c 严格体。判词 H2/H2。
- 规则 D：0x7e12b8 确为 KERNEL32 TlsGetValue 槽，hint 676，提示名字节 a402 546c7347657456616c756500，但槽内 dword 为 0x410d8c，非 0x410dae；七个 dword 实为 .text 内导入提示名结构地址，非 IAT 槽，亦无 0x7d1472 直接跳转。
- 规则 D：0x7d4b92 严格体 25 行，无 +0x50 操作数，按 12 字节步长扫描记录，键在 +4、计数在 0x87cba4；两调用点均压入 [esi+0x50] 私有表，但 0x7d4a7b 在 0x7d482c 严格体（止于 0x7d4974）之外。
- 免费执行 #1867 17 轮 5.07 分、#1868 17 轮 2.53 分无超时；审计 #1869 35 轮 9.03 分 OVERTIME，书面 POS-A1 判词由终报与主会话规则 D 订正。三哈希、1392706 行、21 个 PE 锚点与八项控制复现。
- 看板 253+8=261 行，CR=0；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r314/EVIDENCE_R314.md。

## R315 · 静态本体：12 字节记录模式与第二 TLS 消费者
- 两问：0x7d4b92 的 12 字节记录模式；0x7d4a7b 所属函数如何获取 TLS 对象与传入 +0x50 表。判词 H1/H1。
- 免费执行 1871 8 轮 5.03 分、1872 12 轮 1.75 分无超时；审计 1873 23 轮 10.32 分 OVERTIME，Q1/Q2 均 H1、八控 PASS、一处格式反驳。主会复算 1392706 行、三哈希、八项控制与 14 个 PE 锚点。
- 看板归档两旧段后 247 行，追加后 <=300 行，CR=0；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r315/EVIDENCE_R315.md。

## R316 · 静态本体：12 字节记录追加路径与 0x7d4a10 调用者
- 两问：0x7d48de..0x7d48e7 是否写 0x87cba4 并按 12 字节追加，0x7d4b20..0x7d4b42 是否按 0x87cba4 计数清零整条记录；0x7d4a10 是否有调用者及四全局的 [ebp+8] 选择关系。判词 H2/H1。
- 规则 D：0x7d48de 只读计数，0x7d48e7 add eax,0xc 推进指针，全 TSV 无 0x87cba4 写入；零化循环只清字段 +8，边界来自 0x87cb98/0x87cb9c。唯一调用者 0x7dc703 call 0x7d4a10 压入选择子 22；选择子映射 2到b782dc、15到b782e8、22到b782e0、23到b782e4。
- 免费执行 1875 18 轮 5.28 分无超时、1876 20 轮 8.63 分 OVERTIME；审计 1877 33 轮 7.33 分无超时。主会复算三哈希、1392706 行、全部精确 token、xref、体行数 105/138/25/20 与 PE 锚点，纠正两处控制标签与选择子映射。
- 看板 252+5=257 行，CR=0；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r316/EVIDENCE_R316.md。

=== R317 (2026-12-05) gamemd.exe 静态：copy-on-write 守卫与计数写入点 ===
- 两问：0x7d4888/0x7d488d/0x7d4890 是否构成从共享表 0x87cb20 复制私有表的 copy-on-write 守卫；0x87cba4 是否存在静态写入。判词 H1/H2。
- 规则 D：0x7d4888 加载共享基址到 edi，0x7d488d 比较 [esi+0x50]，0x7d4890 相等才进入复制；0x7d4898 call 0x7c9430 分配，0x7d48a0 mov [esi+0x50],eax，0x7d48a9/af/b0 压入 size/source/dest 后 0x7d48b1 call 0x7d0a20，0x7d48b6 add esp,0xc；两路在 0x7d48b9 汇合。0x87cba4 全表仅 3 行读取、0 行写入，盘上 dword 0xa，对齐指针扫描 0 命中。
- 免费执行 1879 25 轮 5.17 分、1880 29 轮 5.10 分均无超时；审计 1881 24 轮 10.7 分 OVERTIME。主会复算三哈希、1392706 行、八项控制、token/xref/PE 锚点，修正一处操作数空格 predicate 后结论不变。
- 看板 258+5=263 行，CR=0；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r317/EVIDENCE_R317.md。

=== R317 A2/B2 (2026-12-05) gamemd.exe 静态：只读全局与 callee 体语义 ===
- 两问：0x87cba0/0x87cb98/0x87cb9c 是否有静态写者；0x7c9430/0x7d0a20 是否按本体语义为分配器与块拷贝。判词 H2/H2。
- 规则 D：三全局 exact-token 行 2/4/4 全为读，零写者，对齐指针扫描零命中；盘上 dword 0x78/0x3/0x7，计数 0xa 于 0x87cba4，0x78 等于 10 乘 12 字节步长。0x7d0a20 四行 rep movsd 且栈参 [ebp+8]/[ebp+0xc]/[ebp+0x10] 为 dest/src/size；0x7c9430 仅六行 thunk，push 0xb782c4 与 size 后 call 0x7c9442，体内无分配器导入。伪 token 0x7d0a21 操作数零行，执行卡 NEG-B1 FAIL 系地址行口径差异。
- 免费执行 1883 10 轮 2.12 分、1884 11 轮 3.03 分均无超时；免费审计 1885 18 轮 9.65 分 OVERTIME，Q1/Q2 均 H2 且八项控制全 PASS，独立驳倒执行卡 NEG-B1 口径。主会规则 D 复算三哈希、1392706 行、全部计数、xref 54/11、体 6/121、PE 锚点、八项控制与 token 自测。
- 看板先归档最早两段后追加本条，行数 <= 300，CR=0；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r317/EVIDENCE_R317_A2B2.md。
## 第 318 轮 R318 静态本体收口
0x7c946e 30 行体证实为按 0x87c584 分流的双路小分配器：小路径经 0x87c2a8 临界区表 0x7cd9f5/0x7cda56，大路径 16 字节对齐后经 IAT 0x7e1278 调用 KERNEL32 HeapAlloc，句柄取自 0xb78b9c。0x7d06e8 为 11 行回调 thunk，唯一写者 0x7d06be 是临界区保护的交换写入器，指针由参数提供而非立即数，三处调用含分配器重试环 0x7c9461，故语义 H1 但卡片合取判定 H2。free #1887 26 轮 7.68 分、#1888 33 轮 6.35 分无 OVERTIME，audit #1889 见 AUDIT.txt；规则 D 复算三哈希、1392706 行、token 计数、调用交叉引用、体行数 30/37/7/11/13、六项 IAT 解析、四处 PE 锚点及全部正反控 PASS。未改门禁/FACT_INDEX，无动态、无整段 detail、无孤儿。证据 _r318/EVIDENCE_R318.md。

## 第 317 轮 R317 静态本体收口
0x7cfb13 是自包含池分配器体，275 行 777 字节，唯一 ret c3 在 0x7cfe1b；体内对 0x87c584、0xb78b9c、0x7e1278、0x7c946e、0x7cd9f5、0x7cda56 全零，仅两条冷路径 helper 调用 0x7cfe1c 和 0x7cfecd，入站直调三处 0x7c9484、0x7d0fb6、0x7d33ab，R316 三处 HeapAlloc 系越界归属 artifact。0x7d1063 与 0x7d33df 均以 e880f6ffff 和 e804d3ffff 直接调用 thunk 0x7d06e8，经 0xb782c4 门控，二者均不引用 0x7d06be 或 0xb782c8，唯一槽写入 a3c882b700 在 0x7d06d2，判为调用者而非安装者。免费执行 1891 21 轮 7.35 分、1892 23 轮 6.78 分无 OVERTIME；免费审计 1893 十一项全 PASS。主会规则 D 复算哈希、PE 锚点、体界、token、xref、调用点、门控、唯一写槽与全部正反控 PASS。未改门禁/FACT_INDEX，无动态、无整段 detail、无孤儿。证据 _r317/EVIDENCE_R317_STATIC.md。

## 第 317 轮 R317 续静态本体收口
0x7cfe1c 为 53 指令 177 字节竞技场增长 helper，ret c3 于 0x7cfecc，四个 IAT 调用分别为 HeapReAlloc 0x7e12a4、HeapAlloc 0x7e1278、VirtualAlloc 0x7e1294、HeapFree 0x7e127c，句柄 0xb78b9c 三次而全局 0x87c584 零次，唯一调用点 0x7cfbdf。0x7cfecd 为 85 指令 251 字节子竞技场初始化器，ret c3 于 0x7cffc7，仅一次 VirtualAlloc，无句柄与尺寸全局，唯一调用点 0x7cfbee。卡片前提 0x7e127c 为 HeapReAlloc 被否，实为 HeapFree；HeapReAlloc 在 0x7e12a4。thunk 0x7d06e8 无静态可识别安装者：setter 0x7d06be 直调与 token 交叉引用均为零，无 call/lea 物化，写入槽的是调用者栈参数。免费执行 1895 2 轮 7.37 分、1896 8 轮 3.68 分无超时；免费审计 1897 19 轮 5.52 分 69 PASS 0 FAIL。主会规则 D 复算哈希、PE 锚点、导入、体界、token、E8 调用与全部正反控 PASS。已归档最早两段，看板 257 行 CR=0；无动态、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r317/EVIDENCE_R317C.md。
## 第 319 轮 R319 静态本体收口
- 两问：0x87c584 竞技场阈值由哪条路径设置；0x7cfecd 子竞技场是否按 0x1000 步长链接到 0x7000 边界。判词 H1/H1。
- 规则 D：getter 0x7cf762 为 a184c58700c3，setter 0x7cf768 为 8b4424043df8030000760333c0c36a01a384c5870058c3，仅接受不大于 0x3f8 的参数；0x87c584 五处 token 中三处为读，0x7cf779 为写，原始 E8/E9 到两个访问器均为 0。子竞技场 VirtualAlloc 大小 0x8000，edx 为 edi 加 0x7000，行循环 0x7cff3d 至 0x7cff74 每次加 0x1000，共八次。
- 免费执行 1899 26 轮 9.58 分 OVERTIME、1900 11 轮 4.55 分交付；免费审计 1901 23 轮 4.90 分全过 7 项声明与 9 项控制。主会规则 D 复算 SHA、PE 锚点、导入、token、xref、两段体与 20 项正反控全部 PASS，并订正执行卡 A 对 0x7cf779 的误分类。
- 看板先归档最早两段；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r319/EVIDENCE_R319.md。
## 第 320 轮 R320 静态本体收口
- 两问：0x7cf768 阈值 setter 是否有静态间接路由；0x7c946e 是否调用 0x7c9442。判词 H2/H2。
- 规则 D：两个访问器地址的 dword 物化和 E8/E9 交叉引用均为 0，距 0x87c584 token 最近的 ff /2 或 ff /4 点在 0x46f4a6，相距 0x359fcf。0x7c946e 体 78 字节止于 0x7c94bb，三条 E8 仅到 0x7cd9f5、0x7cfb13、0x7cda56；0x7c9442 反而在 0x7c944d 调用 0x7c946e，入站 E8 只有 0x7c8e1d 与 0x7c943a。
- 免费执行 1903 23 轮 6.55 分、1904 18 轮 2.82 分，免费审计 1905 16 轮 5.85 分，均无超时，A1 至 B3 全 PASS；主会规则 D 复算 26 项正反控全 PASS。
- 看板先归档最早两段；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r320/EVIDENCE_R320.md。
## 第 321 轮 R321 静态本体收口
- 两问：阈值访问器 0x7cf762/0x7cf768 是否有基址相对偏移表的静态间接路由；0x7c9442 的两处入站调用是否属同一外层例程。判词 H2/H2。
- 规则 D：绝对地址与 0x3cf762/0x3cf768/0xf762/0xf768 相对偏移槽全为零；E8/E9 到两个访问器为零。78 个带静态 preload 的间接站点仅 14 个不同值，全是 IAT 槽，零命中。0xf768 三处命中 0x4c8573/0x4e3930/0x553a0d 附近只有 IAT 与虚表调用。
- 两处重试调用分属 0x7c8df0 与 0x7c93e8，验证过的入站 E8 分别 11 与 141 个；0x7c8e17 尾块 push 1、0x7c9430 尾块 push [0xb782c4]，参数来源独立。0xb782c4 位于 .data 零初始化尾部，盘上无 raw 字节属正常。
- 免费执行 1907 7 轮 3.03 分、1908 18 轮 3.00 分，均无超时；主会 ruleD 25 项、indirect 6 项、caller 8 项共 39 项正反控全 PASS。
- 看板先归档最早两段；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r321/EVIDENCE_R321.md。
- 审计 1909 报 Q1 DISAGREE、Q2 AGREE，七项控制全 PASS；主会复算裁定 Q1 DISAGREE 系 push imm32 0xf7 误报与错位解码 predicate 缺陷，audit_check.py 30/30 PASS，最终判词维持 H2/H2。
## R317 补充静态本体收口
- 两问：阈值访问器是否仍有栈参数、寄存器尾跳或非标准基址表路由；0x7c9442 两处调用是否属同一族并共享尺寸参数来源。判词 H2/H2。
- 规则 D：三处 0xf768 命中均为 68f7000000 即 push imm32 0xf7；间接候选装载与栈链终点均零，E8/E9 到两个访问器为零。两处分配器调用分属尾块 0x7c8e17 与 0x7c9430，首压参数分别为立即数 1 与 dword ptr [0xb782c4]，调用者集合交集为空。
- 免费执行 1911 与 1912 交付；card A 的 known_dword_slot 正控失败且其唯一路由为 push imm32 假命中，主会复算 25 项全 PASS 并推翻其 H1。等待命令前台 10 分钟转后台、后台再超时后主会停止等待，实测轮次未回收，未记为子代理 OVERTIME。
- 看板先归档最早两段；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r317_followup/EVIDENCE_R317_FOLLOWUP.md。
## 第 317 轮静态本体收口
- 两问：0x595d04/0x595d78/0x595ddb 的 0x140 是否进入分配器尺寸参数，0x7c9461 的回调槽是否有静态安装链。判词 H1（附参数位置订正）/H2。
- 三处 68 40 01 00 00 均调用 A tail 0x7c8e17；0x140 在 0x7c9442 入口为 [esp+4]，[esp+8] 仍是 A tail 压入的 1。回调槽 0xb782c8 仅 4 处引用，唯一写在 0x7d06d2，来源为 0x7d06c6 的调用方栈参，无立即数安装器，槽为虚拟零填充。
- 免费执行 1914 27 轮、1915 25 轮无 OVERTIME；card B 的 POS3 FAIL 是报告口径产物，主会话规则 D 复算 50 项全 PASS。四件套 wx 备份并回读，看板先归档最早两段；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r318/EVIDENCE_R318.md。
## 第 317 轮 R317 第二轮静态本体收口
- 三问：境界全局 0x87cb98/0x87cb9c/0x87cba4 是否有静态写者；setter 0x7d06be 是否可静态到达且 0x7d1063/0x7d33df 是否为其安装包装；三处 0x140 是否同一对象路径。判词 H2/H2/H1。
- 规则 D：三个全局精确命中 4/4/3 全读零写，raw LE32 4/4/3 全为位移内嵌、零指令起点；0x7d06be 的 E8/E9 与 raw LE32 均零，两个兄弟体首直接调用 thunk 0x7d06e8 且分别在 0x7d1059/0x7d33d5 以 0xb782c4 门控；三处 push 0x140 同处 257 行 ret 界定体 [0x595cd3,0x595fa7)，入口 0x595ce0 唯一调用者 0x596274，A tail 0x7c8e17 有 2832 条 E8。
- 免费执行 1917 40 轮、1918 17 轮、1919 19 轮，审计 1920 10 轮，均无 OVERTIME，三卡 AGREE 6/6、6/6、9/9；主会话规则 D 33/33 PASS。已归档最早两段，看板 265 行 CR=0。无启动、无整段 detail、无动态、无孤儿；门禁/FACT_INDEX 未改。证据 _r317/EVIDENCE_R317B.md。
