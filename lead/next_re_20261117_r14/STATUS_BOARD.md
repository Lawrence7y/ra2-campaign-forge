## 第 305 轮 · R305 静态本体：setter 间接进入普查 + 描述符 gate 数据流
- 待答：0x7cf768 是否经间接调用从描述符表进入；0x7cfbdb 的 ebx 来源与 0x7cfbb4/0x7cfbd0 的 [ebx+8] 含义。H2/H1。
- A：全 TSV 含 0x7cf768 立即数装入/存储 0 行、同体间接分派 0 关联、回调表存储 0；精确立即数路径整类排除，算术地址留待。
- B：ebx 由 0xb78b98 经 edx（0x7cfb8f/0x7cfbc7）与 0xb78b8c 经 eax（0x7cfb63/68）派生，0x14 步长；两处 cmp [ebx+8],0 过滤同一描述符 +8 字段，非零才进入 gate 与 0x7cfbdf 唯一 call。
- PE 锚点 0x7cf767=c3、0x7cf768=8b442404、0x7cfbdb=3bd8、0x7cfbdd=750e、0x7cfbdf=e838020000；call census 0x7cf768=0、0x7d0f45=3、0x7cfe1c=1。
- free #1533/#1534（申请80）、audit #1535（申请50）已派，实际轮次待 wait 回收；主会话 20/20 PASS。无动态取证、无整段 detail、无孤儿；门禁/FACT_INDEX 未改。开局看板 260 行，归档最早两段，追加后行数 <=300。证据 _r305/EVIDENCE_R305.md。
- 元数据订正：free #1533 10轮363秒、#1534 25轮229秒（申请80，无 OVERTIME）；audit #1535 申请50未回收最终状态，产物 9 PASS/A4 INF/B4 FAIL，B4 由主会话全 ebx 切片复算反驳，rule-D 13/13 PASS。

R305 审计终版订正：#1535 自订正 B4 由 FAIL 为 PASS/H1，global_terminators 0x7cfb1e:edx,[0xb78b98]，与主会话 rule-D 13/13 PASS 一致，B4 不再作为 finding。
## 第 306 轮 · R306 静态本体：0x87c584 访问普查 + 0xb78b8c/0xb78b90 游标配对
- 待答：0x87c584 是否单写单读？0xb78b8c/0xb78b90 是否在 0x7cfb13 函数内配对？H2/H1（限定口径）。
- A：全 TSV 五处精确引用，一写 0x7cf778、四读 0x7c9473/0x7cf762/0x7d0f9a/0x7d339b，getter/setter 零直接 E8 调用；额外三读者为 cmp 比较链。
- B：0xb78b8c 四引用、0xb78b90 二十一引用；(0x7cfb12,0x7cfe1b] 内 0x7cfb63 读起点、0x7cfdf5 比较边界，0x7cfb03 参数写在上一函数。
- PE 锚点 0x7cf762=a184c58700、0x7cf778=a384c58700、0x7cfb03=a3908bb700、0x7cfb63=a18c8bb700、0x7cfdf5=3b1d908bb700；负控 0x87c585/0xb78b8d 零命中。
- free #1537 19轮253秒、#1538 1轮778秒（OVERTIME），audit #1539 51轮 error_max_turns（OVERTIME）；主会话 14/14、规则 D 25/25 PASS。无动态取证、无整段 detail、无孤儿；门禁/FACT_INDEX 未改。开局看板 256 行无需归档，追加后 <=300。证据 _r306/EVIDENCE_R306.md。
## 第 296 轮 · R296 静态本体：0x87c584 三读者条件链 + 0xb78b8c/0xb78b90 写入生命周期
- 待答：三处 0x87c584 额外读者是否共享同一 guard 源？两全局写入是否构成有界初始化与回收？判词 H1/H1。
- A：0x7c9473/0x7d0f9a/0x7d339b 三个 compare 分支目标为 0x7c949d/0x7d0fe4/0x7d33c0；第三处比较 ebx，另两处比较 esi；上游形态不同。
- B：0x7cf79c-0x7cf7bc、0x7cf7e8-0x7cfb12、0x7cfb13-0x7cfe1b 三段 ret 区间覆盖 0x7cf7ac/0x7cfaf8/0x7cfb63/0x7cfc08/0x7cfdf5/0x7cfe08；写入为 89 0d/89 1d/83 25 而非卡面预设 a3。
- PE 锚点 0x7c9473=3b3584c58700、0x7d0f9a=3b3584c58700、0x7d339b=3b1d84c58700、0x7cfaf8=890d8c8bb700、0x7cfc08=891d8c8bb700、0x7cfe08=8325908bb70000。
- free #1541 9轮143秒、#1542 17轮169秒（均申请80，无 OVERTIME）；audit #1543 未回收且未生成 audit_out.txt，按规则 D 不采信并停精确 PID；主会话 44/44 PASS。无动态取证、无整段 detail、无孤儿；门禁/FACT_INDEX 未改。证据 _r296/EVIDENCE_R296.md。

## R296b · 静态本体：0x87c584 比较源与 0x7cfb03 写入源订正
- 开局两问：三比较点寄存器是否同源？0x7cfb03 写入 eax 是否单源？窗口级 H1/H2，严格数据流 H1（单源位置加条件调整）。
- A：64 行最近定义者 0x7c946f mov esi,[esp+8]、0x7d0f60 mov esi,[ebp+0xc]、0x7d3383 mov ebx,esi；比较字节 3b3584c58700/3b3584c58700/3b1d84c58700，首 ja 目标 0x7c949d/0x7d0fe4/0x7d33c0。
- B：24 行窗口 7 处 eax 写入、最近 call 0x7cfad6 到 0x7ca090；审计与主会话规则 D 否证严格 H2：唯一入边 0x7cfafe，两个路径均从 [ebp+8] 重载 eax，差异仅 0x7cfaed 条件跳过 0x7cfaef sub eax,0x14。
- free #1545 4轮137秒、#1546 17轮238秒无 OVERTIME；audit #1547 wait 超时但产物 205/205 PASS 经规则 D 21/21 采信；lead 60/60 PASS。无动态取证、无整段 detail、无孤儿；门禁/FACT_INDEX 未改。证据 _r296b/EVIDENCE_R296b.md。

## R296c · 静态本体：函数级 def-use 与 0x7cfb03 写入 CFG
- 开局两问：三处 0x87c584 比较寄存器是否共享函数级上游表达式？0x7cfb03 写入 arrival 是否唯一？H1 均成立。
- 三比较根 [esp+8] / [ebp+0xc] / [esp+0x14] 无交集；审计 #1551 修正 Card A S2 字面计数：0x7d106b 后向边使循环内 0x7d0f8e 改写 [ebp+0xc]，S2 实为 3 个 CFG 到达定义而非 1 个。
- 0x7cfb03 arrival 仅 {0x7cfafe jmp, 0x7cfb00 fallthrough}，全 TSV 无额外跳转；唯一值分支 0x7cfaed jbe 跳过 0x7cfaef sub eax,0x14。
- free #1549 13轮200秒、#1550 10轮174秒无 OVERTIME；audit #1551 32轮764秒 OVERTIME，207/207 PASS；lead 33/33 PASS，规则 D S2 11/11 PASS。无动态取证、无整段 detail、无孤儿；门禁/FACT_INDEX 未改。证据 _r296c/EVIDENCE_R296c.md。

## R296 · 静态本体：S1/S3 到达定义与 S3 回路不敏感性
- 开局两问：S1 比较寄存器 esi 是否有后向边回路改写？S3 后向边 0x7d33e9 到 0x7d3394 是否改写 ebx？H1 均成立。
- S1 窗口后向边 0，esi 单一到达定义 0x7c946f；S3 回路体 30 条指令 ebx 写 0 esi 写 0，ebx 单一到达定义 0x7d3383。
- S2 正控复现 {0x7d0f60,0x7d0fee,0x7d1040}；PE 锚点与 +1 负控全部实测匹配。
- free #1553 10轮140秒、#1554 19轮235秒申请 80 无 OVERTIME；audit 1555 18轮479秒无OVERTIME，P1-P4 PASS但P5-P7被输出截断未返回，主会话规则D复算全PASS并记录0x7d06e8 call eax回调ABI依赖 门禁复测当前仅 C16/C16b 两 FAIL，R137 描述过期。无动态取证、无整段 detail、无孤儿；门禁/FACT_INDEX 未改。

## R297 · 静态本体：回调槽写者、dispatcher 调用点与 S3 回路 ABI 边界
- 开局三问：0xb782c8 写者能否枚举？S3 回路直接调用能否静态证明 ebx 保存？写者 ebx-clean 是否蕴含回调 ebx-clean（第三问为Card A推理审计）？前两问成立，第三问不成立。
- 槽 0xb782c8 全 TSV 仅 4 引用、1 写入 0x7d06d2，写源 [esp+0xc] 运行期实参；setter 0x7d06be 无直接调用者。dispatcher 0x7d06e8 恰 3 调用者覆盖 S1/S2/S3。
- S3 回路 30 指令 0 ebx 写，5 次调用中 4 个直接目标已分析；0x7cfb13 18 次 ebx 写均在 push ebx 0x7cfb24 之后、pop ebx 0x7cfe19 与 ret 0x7cfe1b 之前。
- IAT 槽 0x7e1278 由 PE 导入目录命名为 KERNEL32!HeapAlloc，静态可命名；.detour 段 0 行解码，回调身份仍归 win-main。
- free #1557 22轮190秒、#1558 24轮367秒申请80无 OVERTIME；audit #1559 41轮656秒 OVERTIME，P2 INVALID P7 UNRESOLVED；lead 规则 D 复算确认。无动态取证、无整段 detail、无孤儿；门禁/FACT_INDEX 未改。证据 _r297/EVIDENCE_R297.md。

## R296h · 静态本体：dispatcher 实参溯源 + accessor 入口普查
- 开局两问：0x7d06e8 三调用者实参是否结构平行、调用后是否汇合？0x7d06be/0x7d06e2 是否有静态可见入口？判词 S2/S3 对齐平行但 S1 不同、无汇合；两 accessor 零入口。
- 三调用者恰 {0x7c9461,0x7d1063,0x7d33df}；S1 实参 0x7c945d push [esp+4]（跨函数订正），S2/S3 含 83c60f 与 83e6f0 对齐；调用后跳转 0x7c9449/0x7d0f75/0x7d33fd 无汇合。
- 0x7d06be/0x7d06e2 直接调用 0、操作数命中 0、真实落入 0；slot 0xb782c8 四引用一写 0x7d06d2，写源 caller arg [esp+0xc]。
- 九处 PE 锚点逐字匹配，+1 负控全部不同；free #1561 36轮548秒 OVERTIME、#1562 10轮197秒无 OVERTIME（均申请80），audit #1563 6轮117秒申请50无 OVERTIME P1-P7 PASS，lead 规则 D 8/8 PASS。门禁复测仍 C16/C16b 两 FAIL。无动态取证、无整段 detail、无孤儿；门禁/FACT_INDEX 未改。证据 _r296h/EVIDENCE_R296H.md。

## R300a · 静态本体：虚表安装器自引用对与共享尾家族
- 开局两问：0x499cc0/0x499da0 是克隆安装器还是不同初始化器？0x45eb78/0x45eb9a 是同生命周期阶段还是无关类？判词前者为自引用初始化器对，后者为共享尾同族变体。
- 0x499cc9 c706885b7e00 与 0x499da9 c706a05b7e00；PE 0x7e5b88 首槽 0x499cc0、0x7e5ba0 首槽 0x499da0，指回各自写函数，58/52 行引用全为 mov、直接调用 0。
- 0x45eb78 c70604217e00 与 0x45eb9a c70670207e00 同函数（前 ret 0x45e961、后 ret 0x45ebb0、中间无 ret）；0x7e2104 与 0x7e2070 slot1-7 全同、slot0 异且都写 0x7e2198。
- call [eax+0x78] 112 行、jmp [eax+0x10] 3 行；free #1565 20 轮273秒、#1566 30 轮398秒（均申请80无 OVERTIME），audit #1567 24 turns 436 seconds no OVERTIME with 50 requested and P1-P7 all PASS；lead 规则 D 7/7 PASS，门禁仍 C16/C16b 两 FAIL。无动态取证、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r300a/EVIDENCE_R300A.md。

## R296r · 静态本体：安装器静态可达性与共享尾同族独立复核
- 开局两问：0x499cc0/0x499da0 自引用安装器是否有静态直接入口；0x7e2104/0x7e2070 是否共享尾同族。判词前者零直接入口且无非 ret 落入，后者 H1 独立成立。
- 两个入口操作数引用 0、直接 call/jmp 0；前驱 0x499cbd/0x499d9d 均 c20400 ret 4；0x7e5b88/0x7e5ba0 首槽仍分别指回 0x499cc0/0x499da0。
- 0x7e2104 与 0x7e2070 slot1-11 全同、仅 slot0 0x4115a0/0x411650 不同；两个 slot0 体都写 0x7e2198 并 ret 4；两写同函数且中间无 ret。
- free #1569 17 turns 393 seconds no OVERTIME with 80 requested、#1570 25 turns 613 seconds with OVERTIME flag and 80 requested，audit #1571 18 harness turns 202 seconds no OVERTIME with 50 requested and P1-P7 all PASS；lead 规则 D P1-P7 全 PASS，门禁仍 C16/C16b 两 FAIL。无动态取证、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r296r/EVIDENCE_R296R.md。

## R296s · 静态本体：后继虚表 0x7e2198 的第三安装器与十写入分族
- 开局两问：0x4115d0 是否为同族第三独立 slot0 安装器？十处 0x7e2198 写入是否静态可分族？H1 均成立。
- 0x4115d0 体界 0x4115c2/0x4115ed，0x4115d9 写 c70698217e00 到 [esi]；三对 ret 界两两不重叠，入口操作数引用 0。
- 十处写入分五组：三处 0x4115xx [esi]、一处 [eax]、两处 [esi] 52/55 行体、两处 [esp+0x44] 共享 290 行体、两处全局目标 0xb2d928 与 0xb2d7f0；全局 BSS 尾部无文件字节不伪造。
- free #1573 12 harness turns 214s no OVERTIME and #1574 19 turns 410s no OVERTIME both 80 requested; audit #1575 13 turns 281s no OVERTIME 50 requested P1 to P7 all PASS with [esi]-writer count corrected from three to five; lead rule-D 31 of 31 PASS sha256 7ca70185335ec1a9dabf47514b2f177ffddaa5be86807ddc362576ff1ae63b59。门禁复测仍仅 C16/C16b 两 FAIL。无动态取证、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r296s/EVIDENCE_R296S.md。

## R296t · 静态本体：0x7e2198 栈写 CFG 非互斥与操作数命中闭包
- 开局两问：0x5ff593 与 0x5ff715 是否分支互斥，判 H2；全 TSV 对 0x7e2198 操作数命中是否闭合为十写入，判 H1。
- 区间 0x5ff413 至 0x5ff7f6 共 292 行，条件跳转 15、无条件 jmp 2，目标分布 before 8/between 5/after 4/outside 0；BFS 证 0x5ff590 可达 0x5ff715，0x5ff712 不可达 0x5ff593。
- 十处命中全为 mov 立即数存储，load/register-transfer/call-jmp/other 均 0；PE 首槽 0x4115d0 落在 0x4115c2 至 0x4115ed 的 0x4115d9 安装体内。
- free #1577 46 turns 333s、#1578 7 turns 179s no OVERTIME，均申请 80；audit #1579 13 turns 102s no OVERTIME P1-P7 PASS；lead rule-D 24/24 PASS sha256 1d118315e8840b6ee1fff09cbcb5ea06bee4f028090e8a4e654d27b236b884aa。
- 门禁复测仍仅 C16/C16b 两 FAIL，未改门禁/FACT_INDEX；无动态取证、无整段 detail、无孤儿。证据 _r296t/EVIDENCE_R296T.md。
## 第 296 轮 · R296U 静态本体：桥 0x7c9442 共享重试体与分配释放边界
- 待答：0x7c9442 是否仅由薄壳 0x7c8e17 调用；0x7c8b3d 与 0x7c8e17 是否静态配对。判词 H2/H1。
- A：精确解码两处调用 0x7c8e1d e820060000 与 0x7c943a e803000000；后者首参 0。体 16 行调用 0x7c946e 与 0x7d06e8 各一，[esp+4] 三读、[esp+8] 一读，0x7c9469 jne 0x7c9449 重试回路。
- B：0x7c8b3d 4498 调用者、0x7c8e17 2832 调用者，交集 0；ret 体分别调用 0x7c93e8 与 0x7c9442，push/pop 为 1/1 与 2/2，无直连。运行期配对留 win-main。
- free #1581 16 轮 181 秒、#1582 18 轮 373 秒无 OVERTIME，均申请 80；audit #1583 23 轮 220 秒 P1-P8 PASS；lead 规则 D 42/42 PASS，sha256 0f6719aaef11d9dad9ff8f913ab08cda0cde724ebef04bdfd5debe95b778e6b3。
- 门禁复测仍 C16/C16b 两 FAIL，未改门禁/FACT_INDEX；无动态取证、无整段 detail、无孤儿。证据 _r296u/EVIDENCE_R296U.md。


## 第 296 轮 · R296V 静态本体：0xb782c4 静态门与 dispatcher 0/1 返回
- 待答：0xb782c4 是否三读零写静态门；0x7c9457 是否比较 0x7c946e 返回值，dispatcher 是否透传回调 eax。判词 H1/H2 否证。
- 全 TSV 三引用 0x7c9430 push、0x7d1059 cmp、0x7d33d5 cmp，写者 0，伪操作数 0xb782c5 零命中；两门到 0x7d06e8 调用点 0x7d1063 与 0x7d33df。
- 0x7c946e ret 界定体 30 行，桥 0x7c9457 比较返回值与 [esp+8]；dispatcher 两 ret 0x7d06ff/0x7d0702，门失败 0，成功回调非零 1。
- free #1585 20 轮 215 秒、#1586 23 轮 168 秒无 OVERTIME，audit #1587 10 轮 141 秒 P1-P9 PASS；lead 规则 D 订正后 55/55 PASS。
- 门禁复测仍 C16/C16b 两 FAIL，C16b unpinned 73；未改门禁/FACT_INDEX；无动态取证、无整段 detail、无孤儿。证据 _r296v/EVIDENCE_R296V.md。


## 第 296 轮 · R297W 静态本体：0xb782c8 单写槽与 dispatcher 三调用点实参形态
- 待答：0xb782c8 是否单写槽；三调用点是否仅对齐与门控差异。判词 H1/H2。
- 全 TSV 四引用：0x7d06ca 读、0x7d06d2 唯一写、0x7d06e2 读、0x7d06e8 dispatcher 读；0xb782c9 零命中。
- 三调用点 push 数 2/5/4；add 0xf 与 and 0xfffffff0 对在 0x7c9461 体零、0x7d1063 体二、0x7d33df 体一。
- free #1589 29轮455秒、#1590 11轮147秒无 OVERTIME；audit #1591 竞态空目录全 FAIL 不采信；lead 规则 D 38/38 PASS。
- 门禁仍 C16/C16b 两 FAIL，C16b unpinned 74；未改门禁/FACT_INDEX；无动态取证、无整段 detail、无孤儿。证据 _r297w/EVIDENCE_R297W.md。

## 第 296 轮 · R300b 静态本体：0xb782cc 双阶段槽与完整函数闭合
- 待答：0xb782cc 是否仅四引用二写二读；首 ret 体是否构成闭合三分派。判词 H1/H2。
- 全 TSV 四引用：0x7d10ea 读、0x7d110e 写、0x7d112e 写、0x7d114d 读；伪操作数零命中；六处直接调用 0x7d10c2。
- 首 ret 体 0x7d10c2 至 0x7d11d5 七条分支外逃；完整函数至 0x7d1310 共 213 行、29 分支、零外逃。
- free #1593 22轮160秒、#1594 32轮289秒，审计 #1595 14轮197秒；规则 D 40/40 PASS。
- 门禁 rc=1 仍 C16/C16b 两 FAIL，C16b unpinned 75；未改门禁/FACT_INDEX；证据 _r300b/EVIDENCE_R300B.md。

## 第 296 轮 · R302 S302 静态本体：调用形态与外围全局双 H2
- 待答：0x7d10c2 六调用点是否同实参族；0x7e12a8/0x7e12b0 是否仅单调用槽。判词均 H2。
- 六调用点 push 数 10/9/8/8/9/8，六种实参键，无 add 与 and 对齐对；PE e8 目标全为 0x7d10c2，伪目标零命中。
- 两全局共 13 解码引用，11 间接调用 2 间接跳，零写者，10 处在 0x7d10c2 体外；PE ff15/ff25 锚点与 +1 负控实测匹配。
- free #1597 29轮623秒有 OVERTIME 记录，#1598 19轮172秒、audit #1599 22轮282秒无 OVERTIME；lead 规则 D 24/24 PASS。
- 门禁 rc=1 仍 C16/C16b 两 FAIL，C16b unpinned 76；未改门禁/FACT_INDEX，无动态取证、无整段 detail、无孤儿。证据 _r302/EVIDENCE_R302_S302.md。
## 第 296 轮 R296W 静态本体收口
0x7d10c2 六调用点分四体，第二共享体两分支可跳过第二次调用，H2；0x7e12d4 五引用与 0x7d9729 三调用跨六体且仅两体共现，H2。free #1601 17 轮、#1602 19 轮、audit #1603 16 轮均无 OVERTIME；规则 D 47/47 PASS。门禁 C16/C16b 两 FAIL，C16b unpinned 77。证据 _r296w/EVIDENCE_R296W.md。
## 第 296 轮 R296X 静态本体收口
两条旁路门测不同值，两次初始化器调用八参数四处不同，H1 除附间接前调用使 ebx 严格 callee-saved 证明未给；安装器族 110 个 ret 界定体 58 加 52，H1。free #1605 13 轮、#1606 26 轮、audit #1607 17 轮 OVERTIME 8.75 对 8.0 分钟，规则 D 27/27 PASS。门禁 C16/C16b 两 FAIL，C16b unpinned 78，未改门禁/FACT_INDEX，无动态、无整段 detail、无孤儿。证据 _r296x/EVIDENCE_R296X.md。
## 第 296 轮 R297Y 静态本体收口
安装器族无直接 e8 调用，PE 虚表槽位引用安装器，H2 表间接可达；两虚表写入体 58 与 52 交集零，0x499da0 在 PE 仅一处且两表相差 0x18 为同一 dword，H2 表值层汇聚。free #1609 4 轮、#1610 16 轮、audit #1611 9 轮，规则 D 34/34 PASS，P1/P9 账面 FAIL 已复算。门禁 C16/C16b FAIL，追加前 C16b unpinned 79，未改门禁/FACT_INDEX，无动态、无整段 detail、无孤儿。证据 _r297y/EVIDENCE_R297Y.md。

## 第 296 轮 R296Z 静态本体收口
两虚表 58 加 52 写入体无独占共同前序，全覆盖后续签名同时命中 82/1732 非目标写，H3；0xb782c4 三读零写零填充、0xb782d8 一读四写，H2；free #1613 36 轮、#1614 39 轮、audit #1615 19 轮均记录 OVERTIME，规则 D 39/39 PASS。门禁 C16/C16b FAIL，追加前 C16b unpinned 80，未改门禁/FACT_INDEX，无动态、无整段 detail、无孤儿。证据 _r296z/EVIDENCE_R296Z.md。
**AAAA · R296AA 收口.** .rdata 槽 0x7e5b88 与 0x7e5ba0 分别硬编码安装器入口 0x499cc0 与 0x499da0，零重定位；110 个 c706 写入体写入槽地址而非安装器地址，H2。安装器入口是写入体内部第二条指令：0x499cc0 在体 0x499cbe 至 0x499cdd 内写 0x7e5b88 并条件调用 0x7c8b3d，0x499da0 在体 0x499d9e 至 0x499dbd 内写 0x7e5ba0；两族均零直接调用可达，匹配对照 110 体中 28 体内进入，H1 家族对对照，无族间不对称。free #1617 27 轮、#1618 20 轮均无 OVERTIME，audit #1619 发出 P1 至 P9 事实后脚本自身在 P9 代码崩溃，结论均由主会话复算；规则 D 32/32 PASS。门禁 C16/C16b FAIL，追加前 C16b unpinned 81。无动态、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r296aa/EVIDENCE_R296AA.md。
## 第 296 轮 R296AB 静态本体收口
两族 c706 写入体确认为正规 MSVC 虚表，槽 1 共享 thunk 0x4c9150，110/110 条件调用共享 helper 0x7c8b3d；按 vtable[-1] 纠正 RTTI 绑定：0x7e5b88 为 Blitter、0x7e5ba0 为 RLEBlitter、0x7e5bc4 为 DynamicVectorClass。free #1621 10 轮、#1622 39 轮无 OVERTIME，audit #1623 17 轮 OVERTIME 8.9 分，P4/P8 经主会话复算接受，规则 D 53/53 PASS。门禁 C16/C16b FAIL，C16b unpinned 82，未改门禁/FACT_INDEX，无动态、无整段 detail、无孤儿。证据 _r296ab/EVIDENCE_R296AB.md。

## 第 296 轮 R296AC 静态本体收口
第三虚表 0x7e5bc4 的 slot0 0x49ee10 是函数入口而非 c706 内部入口，34 行体内写 0x7e5c24、两次调用共享 helper 0x7c8b3d；三个 slot0 入口零直接 e8 调用。三虚表头 58/52/13 处引用全为逐对象写槽，1482 条 rep movsd 零命中，无模板拷贝。free #1625 19 轮、#1626 22 轮、audit #1627 20 轮均无 OVERTIME，审计 P1 至 P10 全 PASS，规则 D 25/25 PASS。门禁 C16/C16b FAIL、C16b unpinned 83，未改门禁/FACT_INDEX，无动态、无整段 detail、无孤儿。证据 _r296ac/EVIDENCE_R296AC.md。


## 第 296 轮 R296Q 静态本体收口
13 处 0x7e5bc4 写槽分布于 12 个 ret 界体，目的类别 8 esi、2 eax、2 esp、1 ebp，opcode c706 8、c700 2、c744 2、c785 1；12 个入口零直接 e8 调用但缺正控。0x7e5c24 为 ?$VectorClass@PAD 基类虚表，slot0 0x49efa0，0x49ee16 写入属基类虚表安装而非派生覆盖；两条 RTTI 链和七槽虚表均由 PE 字节复现。free #1629 25 轮、#1630 12 轮、audit #1631 21 轮均无 OVERTIME，P1 至 P10 全 PASS，规则 D 77/77 PASS。门禁 C16/C16b FAIL，C16b unpinned 84，未改门禁/FACT_INDEX，无动态、无整段 detail、无孤儿。证据 _r296/EVIDENCE_R296Q.md。

## 第 297 轮 R297S 静态本体收口
直调检测器正控 0x40100a 到 0x407100 与负控 0x4070ff 均成立；12 个 0x7e5bc4 写槽 ret 界体入口及 plus-one 伪入口全部零直接 e8 调用与零 operand-text 调用。严格口径 0 个纯 init 体、12 个 embedded/temporary 体，宽松口径 7 体带 init 指示但纯 init 为 0，首处虚表写入均距体首至少 26 行。0x7e5bc4、0x7e5be4、0x7e5c04、0x7e5c24 四条 PAD 虚表链经 PE 字节与 symbols.json 双证成立，TSV 命中 13/2/7/6，四个 plus-one 伪值全零；free #1633 41 轮有 OVERTIME、#1634 12 轮无 OVERTIME，均申请 80 轮；规则 D 62/62 PASS、产物核验 20/20 PASS。门禁 C16/C16b FAIL，C16b unpinned 85，未改门禁/FACT_INDEX，无动态、无整段 detail、无孤儿。证据 _r297/EVIDENCE_R297S.md。

## 第 297 轮 R297T 静态本体收口
间接引用口径：12 个写 0x7e5bc4 的 ret 界体零计算目标 e8 调用、零操作数文本 call/jmp、零间接 call/jmp；唯一 0x49db2a jne 0x49db6a 按分支单列。slot0 口径：0x49ee10、0x49f040、0x49eff0、0x49efa0 均为 push esi 真入口并各写一条 c706 虚表，前两体写基类虚表、后两体写自有虚表。主会话规则 D 135/135 PASS，门禁仍 C16/C16b 2 FAIL。证据 _r297/EVIDENCE_R297T.md。
## 第 297 轮 R297U 静态本体收口
0x49db2a 与 0x49db6a 之间有 0x49db69 一处 ret，同 ret 界定体假说否证；ebp 活跃性支持目标为同一物理帧的分支臂。四个 slot0 体各一处写槽、三处字段写、两处 helper 调用。free #1640 18 轮、#1641 33 轮无 OVERTIME，audit #1642 35 轮 OVERTIME 11.17 分；主会话规则 D 42/42 与帧 13/13 全 PASS，门禁仍 C16/C16b 2 FAIL。证据 _r297b/EVIDENCE_R297U.md。
## 第 297 轮 R297V 静态本体收口
59 条尾部分支仅一条跨 0x49db69，两出口均恢复 0x134 栈帧、零新帧，H1 单函数多出口；四个 slot0 体 24 行 73 字节，掩码后六对全等，H1 同模板。free #1644 17 轮无 OVERTIME、#1645 12.52 分 OVERTIME、audit #1646 13.02 分 OVERTIME，C1-C10 PASS，D1 已修；主会话复算关键数字全 PASS，门禁 C16/C16b 2 FAIL。证据 _r297v/EVIDENCE_R297V.md。
## 第 297 轮 R297W 静态本体收口
47 处直调 17 个目标，10 个 c2 ret imm16、7 个 c3 ret，19 处调用点有即时栈清理，按 232 加权建模后残余仍非零，全函数 esp 不闭合；PAD 两 vptr 0x7e5c24 与 0x7e5c04 为不同 RTTI 类型，slot0 分别 0x49efa0 与 0x49eff0，代码模板同不等于对象类型同。free #1648 13 轮、#1649 26 轮无 OVERTIME；audit #1650 被重启中断 0 轮 9.2 分 OVERTIME 无产物，主会话规则 D 复算完成。门禁 rc=1 仍 C16/C16b 两 FAIL，C16b unpinned 89。证据 _r297w/EVIDENCE_R297W_STATIC.md。
## 第 297 轮 R297X 静态本体收口
四张 PAD 虚表 PE 七槽与 symbols.json 全部 7/7 一致，但槽级重合四项，整体数组身份判据 H2；TSV 命中 13/2/7/6，17 处 [esi] 存储；0x49eceb 上下文不同于三个 slot0 体，统一字段签名被否证。free #1653、#1654、#1655 派发 80 轮，写入证据时未回收且无产物，主会话规则 D 复算全部数字。证据 _r297x/EVIDENCE_R297X_STATIC.md。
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
