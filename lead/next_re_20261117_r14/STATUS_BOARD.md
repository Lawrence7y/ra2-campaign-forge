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
