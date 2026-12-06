## R341 · 2026-12-05 · CRT 版本全局零读者与 0x7cf77f 上游直接调用
- Q1 H2：0xb781c8/0xb781cc/0xb781d0/0xb781d4 语料各 1 条写、零读、零取址；PE 各 1 处小端序列全在 .text 写指令内部，.rdata/.data/.rsrc/.detour/头均 0。四条写来自 GetVersion 结果拆分，判为只写 CRT 版本簿记，非游戏状态。
- Q2 H1：0x7cf77f 至 0x7cf79b 最小 ret 有界函数入口 0x7cf77f，有唯一直调 0x7cf6d1（e8a9000000，位于 0x7cf6b1..0x7cf6e8）；进入区间控制流边 0、地址指针 0；0x7cf792 test eax,eax 使 0x7cf799 jne 方向静态不可判定。
- 免费 HY4 任务 2113 用 38 轮且有 OVERTIME 17.85 对 8.0 分，2114 用 9 轮无 OVERTIME，均申请 80 轮；主会话规则 D 一脚本复算全部 PASS。
- 看板先归档最早两段；无 gamemd 启动、无整段 detail、无动态推断、无孤儿进程，门禁/FACT_INDEX 未改。证据 _r341/EVIDENCE_R341.md。

## R342 · 2026-12-05 · HeapCreate 包装器唯一入口与 CRT 启动定性
- Q1 H1：0x7cf6b1 仅 0x7cd868 e8441e0000 一条 E8 直调，rel32 7748；E9/EB 0，token 1，PE b1f60700 绝对指针 0，伪 b2f60700/b0f60700 均 0。调用体 0x7cd80f..0x7cd90b 共 81 指令、13 直接边。
- Q2 H1：包装器 0x7cf6b1..0x7cf6e8 唯一 E8 为 0x7cf6d1 e8a9000000 到 0x7cf77f；IAT 解析 HeapCreate/HeapDestroy/HeapAlloc，调用体 12 写全为栈局部或绝对标量，vtable 与对象风格字段写 0。0x7cf799 jne 方向仍待动态 ZF。
- 免费 HY4 任务 2116 用 11 轮、2117 用 16 轮，无 OVERTIME；deepseek 审计 2118 用 50 轮无 OVERTIME，主会话规则 D 复算全 PASS。
- 看板 256 行无需归档，CR 全保持；无 gamemd 启动、无整段 detail、无动态推断、无孤儿进程，门禁/FACT_INDEX 未改。证据 _r342/EVIDENCE_R342.md。
## R343 · 2026-12-05 · CRT 命令行全局双消费者与 0x14 步长双体
- Q1 H2：0xb78ba8 唯一写 0x7cd89b 接 GetCommandLineA；两读 0x7d5a77/0x7d5ba2 分属裁剪体 0x7d5a68..0x7d5abf 与 argv 构造体 0x7d5b79..0x7d5c11，各自唯一 E8 来自 CRT 体 0x7cd8c6/0x7cd8aa。
- Q2 H1：0x14 步长两组分属 0x7cf7e8..0x7cfb12（3 条直调，字段 101 行）与 0x7d02be..0x7d038e（直调 0，字段 8 行），步长 motif lea eax,[eax+eax*4] 加/减 0x14 一致但字段序列不同。
- 免费 HY4 卡 2120/2121 均申请 80 轮并交付结果；wait_subagents 阻塞未正常回收，辅助等待进程已终止；主会话更正 E8 rel32 小端解码后复算全 PASS，0x7cf6b1 仍唯一由 0x7cd868 调用。看板 251 行无需归档，CR 全保持，无 gamemd 启动、无整段 detail、无动态推断、无孤儿进程，门禁/FACT_INDEX 未改。证据 _r343/EVIDENCE_R343.md。
## R344 · 2026-12-05 · 移除体入口无静态指针与三调用者无字段写
- Q1 主会话 H3：0x7d02be 的 PE dword、TSV lea、E8/E9 直调均为 0，入口读 0xb78b90 守卫且为 0 时 je 0x7d038e 跳过；HY4 2123 以体内 IAT 间接调用判 H2（运行期候选）。0xb78b90 4 写全在游戏代码体，CRT 写 0。
- Q2 H2：0x7cf7e8 三调用者 0x7c9406/0x7d0fd8/0x7d101c 所在体对 watched globals 与 0x14 字段写均 0；0x7d0f8e 的 ebp+0xc 是栈槽误报，0x7d0fd8 与 0x7d101c 同体。
- 免费 HY4 任务 2123/2124 实际 12/25 轮，均申请 80 轮并回收，无 OVERTIME；主会话 _r344/lead_recompute.txt 复算全 PASS。看板 255 行无需归档，CR 全保持，无 gamemd 启动、无整段 detail、无动态推断、无孤儿进程，门禁/FACT_INDEX 未改。证据 _r344/EVIDENCE_R344.md。
## R345 · 2026-12-05 · 移除体 IAT 解析与守卫写体调用者零差异
- Q1 H1：0x7d02e2 ff1590127e00 解析为 KERNEL32.dll VirtualFree hint 703，0x7d034f ff157c127e00 解析为 KERNEL32.dll HeapFree hint 415；两 IAT RVA 各唯一命中导入槽，伪 RVA 命中 0，PE 与 TSV 调用字节一致，不作运行期调用断言。
- Q2 H2：0xb78b90 四写体中 0x7cf7e8 与 0x7cfb13 各有三条 E8 调用者，0x7cf79c 与 0x7d02be 零调用者；六个调用者 ret 有界体 watched globals 写 0，静态无法区分复位路径。
- 免费 HY4 任务 2126/2127 实际 20/22 轮，均申请 80 轮；2127 有 OVERTIME 记录。主会话 _r345/lead_recompute.txt 全 PASS。看板 259 行无需归档，CR 全保持，无 gamemd 启动、无整段 detail、无动态推断、无孤儿进程，门禁/FACT_INDEX 未改。证据 _r345/EVIDENCE_R345.md。
## R346 · 2026-12-05 · 调用体 HeapAlloc 边与三写体 API 角色
- Q1 窄义 H1：0x7c9484 严格体 0x7c946e..0x7c94bb 共 30 行，三直接 E8 出边，唯一间接调用 0x7c94b3 经 0x7e1278 解析为 HeapAlloc；tracked globals 与 vtable immediate 全 0。H1 仅由分配器调用支撑，不声称对象构造。
- Q2 H2：三写体行数 7/264/275；仅第二体 0x7cfaac 唯一解析 HeapFree，并有两条 mov 式字段写；另两体无 IAT 且仅 guard clear。
- 免费 HY4 2129/2130 实际 51/15 轮，2129 有 OVERTIME；2131 审计 wait 超时未回收，不采信。主会话复算 28/28 PASS。看板先归档两段，CR 全保持，无 gamemd 启动、无整段 detail、无动态推断、无孤儿进程，门禁/FACT_INDEX 未改。证据 _r346/EVIDENCE_R346.md。


## R347 · 2026-12-05 · 临界区 helper 角色与 ja 分支运行时依赖
- Q1 H2：0x7cd9f5..0x7cda55 37 行，InitializeCriticalSection 与 EnterCriticalSection；0x7cda56..0x7cda6a 7 行，LeaveCriticalSection。两体跟踪全局与 vtable 写全 0，入口边 55/71。
- Q2 H3：0x7c9473 cmp esi 对 0x87c584 静态 0x3f8，esi 是运行时参数，ja 不能静态选路；fallthrough 走 0x7cfb13，branch 走 HeapAlloc。
- 复算：_r347/lead_recompute.txt 51/51 PASS；免费 HY4 2133/2134 用 21/28 轮，无 OVERTIME；证据 _r347/EVIDENCE_R347.md。
- 卫生：无 gamemd 启动，无整段 detail，无孤儿进程，门禁/FACT_INDEX 未改，CR 全保持。


## R348 · 2026-12-05 · 0x7c9430 生产者链与 0x87c2a8 静态索引上界
- A H3：0x7c9430..0x7c9441 6 行是 push 0x18 后紧邻目标；HeapAlloc 位于嵌套 0x7c946e 体 0x7c94b3。字面 InitializeCriticalSection 调用 10 处，0x7cda32 非唯一；0x7c93f5 无 TSV 行。入口边 54/10/172/0。
- B H1：0x87c2a8 4 处引用全为表基或 eax*4 缩放；0x87c584 静态 0x3f8 是数据，无指令立即数上界；不作运行期索引断言。
- 复算：_r348/lead_recompute.txt 79/79 PASS；免费 HY4 2136/2137 用 21/25 轮，无 OVERTIME；证据 _r348/EVIDENCE_R348.md。
- 卫生：无 gamemd 启动，无整段 detail，无孤儿进程，门禁/FACT_INDEX 未改，CR 全保持。


## R349 · 2026-12-05 · HeapAlloc 参数链与临界区调用点分组
- A H1（限定）：0x7c94b3 HeapAlloc 槽 0x7e1278 的三个连续压栈为句柄 0xb78b9c、flags 0、上舍入到 16 的大小 esi；0x7d06e8 是全局函数指针回调，三处 E8 入口，零跳转或指针入口。
- B H3（字面）/结构 H2：十处 InitializeCriticalSection 分属十个体，仅 0x7cd9f5 体引用 0x87c2a8，0x87c2a0 不在十体内；无关体有 vtable 式写，体 6 无。
- 复算：_r349/lead_recompute.txt 61/61 PASS；免费 HY4 2139/2140 用 44/10 轮，无 OVERTIME；证据 _r349/EVIDENCE_R349.md。
- 卫生：无 gamemd 启动，无整段 detail，无孤儿进程，门禁/FACT_INDEX 未改，CR 全保持。


## R350 · 2026-12-05 · 0x18 对象布局与回调写入源
- A H2：0x7cd9f5 体 38 行，对 0x18 对象仅 0x7cda38 偏移 0 的 store，无表写入；0x7cda15 更正为 mov edi,eax，0x7cda1a 更正为 jne。
- B H2：0xb782c8 唯一写入 0x7d06d2 值来自 0x7d06c6 mov eax,[esp+0xc] 非导入槽；三调用者结果处理字节各异，体行数更正为 16/125/54。
- 复算：_r350/lead_recompute.txt 73/73 PASS；免费 HY4 2142/2143 用 10/26 轮，无 OVERTIME；证据 _r350/EVIDENCE_R350.md。
- 卫生：无 gamemd 启动，无整段 detail，无孤儿进程，门禁/FACT_INDEX 未改，CR 全保持。


## R351 · 2026-12-05 · 0x7c93e8 释放链与 0x87c2a8 唯一写入者
- A 卡面 H3，主会话更正为函数级 H1：精确 0x7c93e8..0x7c9416 20 行零 store零 IAT，完整函数至 0x7c942f 含第二 key 9 的 0x7cda56 与 0x7c9428 HeapFree 槽 0x7e127c；0x7cf7bd..0x7cf7e7 是 0x14 步长查找。
- B H1：0x87c2a8 全库四处引用仅读/取址，唯一写入 0x7cda38 893e，esi 源自 0x7cda04 lea；假目标零行。
- 复算：_r351/lead/lead_recompute.txt 48/48 PASS；免费 HY4 2145/2146 用 7/42 轮，无 OVERTIME；证据 _r351/EVIDENCE_R351.md。
- 卫生：无 gamemd 启动，无整段 detail，无孤儿进程，门禁/FACT_INDEX 未改，CR 全保持。

## R352 · 2026-12-05 · static 0x7cf7e8 global mutation and 0x7cf7bd table descriptor
- Card A H2: 0x7cf7e8..0x7cfb12, 264 rows, absolute stores 0xb78b94/8c/90/88, direct 0x7ca090, IAT VirtualFree x2 and HeapFree x1.
- Card B H2: 0x7cf7bd..0x7cf7e7, 14 rows, 0x14 stride, 0xb78b94 count and 0xb78b98 base; no allocator-family store provenance.
- Lead recompute 31/31 PASS, audit recompute 14/14 PASS; free HY4 2148 17 turns and 2149 30 turns, both no OVERTIME; audit 2150 27 turns with OVERTIME.
- No gamemd launch, no whole-text detail, no dynamic inference, no gate or FACT_INDEX edit, no orphan processes.


## R353 · 2026-12-05 · 0x7c93e8 caller contexts and 0x7ca090 helper
- Card A H2: 172 E8 callers of 0x7c93e8 have mixed key forms; no uniform producer family. Body 0x7c93e8..0x7c942f, 29 rows, two rets, three push 9 rows, IAT HeapFree 0x7e127c.
- Card B H2: 0x7ca090..0x7ca1ee 113-row internal helper, 0 IAT releases, 0 release-family calls, 18 pointer-relative stores, 188 callers; 0x7ca1d8 linear E8 is jump-table data.
- Lead recompute 47/47 PASS, audit recompute 6/6 PASS; free HY4 2152 13 turns, 2153 31 turns, audit 2154 26 turns, all no OVERTIME.
- No gamemd launch, no whole-text detail, no dynamic inference, no gate or FACT_INDEX edit, no orphan processes.
## R354 · 2026-12-05 · 0x7ca090 调用族与跳转表静态复核
- 2156 HY4 free 执行 25/80 轮：188 个 0x7ca090 调用者判 H2 混合族，register derived 183、immediate 4、stack derived 1，28 种后置形状、129 个函数区域。
- 2157 HY4 free 执行 20/80 轮：跳转表判 H2 内部路径，12 个真实表目标，释放族命中 0。
- 2158 deepseek 审计 33/65 轮，OVERTIME 9.2 分对 8.0 分预算，REJECT 6/8；主会话复算确认两项 FAIL，候选值格式作废，释放族排除保留。
- 主会话复算 29/29 PASS；产物 _r354/；四件套写入前均做 wx 备份与 sha256 断言；看板 206 行无需归档。
## R355 · 2026-12-05 · flagged 候选值修正与立即数调用点分族
- 2160 HY4 free 执行 19/80 轮：重做 0x7ca1e8/0x7ca1f0/0x7ca1fc/0x7ca210 的 4B/8B PE 内存值，真值 0x0788068a 等全非节内地址、无 corpus 行、释放族命中 0，判 H2；R354 0x68a 作废。
- 2161 HY4 free 执行 18/80 轮：四个立即数 key 调用点判 H2 两区域两形态；0x4a4798 单独一族，0x52bbee/0x52bc60/0x52bd08 同族。
- 2162 deepseek 审计 22/65 轮无 OVERTIME，CONFIRM 8/8；主会话复跑审计脚本逐项匹配。主会话独立复算 36/36 PASS。
- 证据 _r355/EVIDENCE_R355.md；四件套写入前 wx 备份与 sha256 断言；未启动 gamemd，未改门禁与 FACT_INDEX，无孤儿进程。
## R356 (2026-12-05) 0x7ca090 参数来源与跳转表构造分族
- 2164 HY4 free 18/80 轮自报（harness 62）：_r356/cardA，H2，184 站点 53 形态，最高频 26 次 14.2%，栈站点 0x7da295 独立。
- 2165 HY4 free 26/80 轮自报（harness 75）：_r356/cardB，H2，12 目标同区域两种构造签名各 6，全局写与 vtable 间接调用 0。
- 主会话独立复算 38/38 PASS；审计 2166 REJECT 4/9 经主会话复算 36/36 判定为口径缺陷。
- 卫生：CR 保持，门禁/FACT_INDEX 未改，无 gamemd 启动、无整段 detail、无动态推断、无孤儿进程。

## R357 (2026-12-05) 0x7ca090 生产者链与单一函数分族
- 2168 HY4 free 51/80 轮：_r357/cardA，H1，26 站全部字节验证；producer 类 4，站点类 2，top 20 站，18 个 .data 全局基址全有非零 xref。
- 2169 HY4 free 34/80 轮：_r357/cardB，H2，12 目标同处 0x7ca090..0x7ca226；6+6 两签名不分成两个函数，起点 E8 xref 188。
- 主会话独立复算 32/32 PASS；审计 2170 9/9 PASS CONFIRM，主会话审计复算 7/7 PASS。
- 卫生：CR 保持，门禁/FACT_INDEX 未改，无 gamemd 启动、无整段 detail、无动态推断、无孤儿进程。

## R358 (2026-12-05) 18 全局基址分簇与节外 E8 目标
- 2172 HY4 free 12/80 轮：_r358/cardA，H2，18 基址成 9 簇每簇 2，top-3=6，严格 c7 05 写单窗口最多 1 个簇内基址。
- 2173 HY4 free 15/80 轮：_r358/cardB，H2，精确 0xf07d1e7e 仅 1 处 0x7ca1d8；披露精确 8 站点门槛未达，改用 9 个全语料节外目标类别。
- 主会话独立复算 42/42 PASS（首版 mov 口径错误已修正）；审计 2174 REJECT 7/9，主会话复算判定两条 FAIL 为口径与已修正文件问题。
- 卫生：CR 保持，门禁/FACT_INDEX 未改，无 gamemd 启动、无整段 detail、无动态推断、无孤儿进程。


## R359 (2026-12-06)
- 主攻静态：2176 HY4-free 14/80 轮交付 _r359/cardA（H2，0x00b76980/0x00b76988 114/38 引用，16 共享窗口，假兄弟控制披露）；2179 HY4-free 33 轮交付 _r359/cardB（H2，8 站点 0/8 jmp 表、8/8 无导入无绝对操作数、全在映像外，卡片假阈值前提披露）。
- 审计 2178 deepseek 43/65 轮 [OVERTIME 14.97min vs 8min]，REJECT 5/9；主会话复算确认实质计数一致，已归因首版 B 与调度卡错误。lead 复算 _r359/lead/lead_recompute.txt CHECKS 50 PASS 50 FAIL 0。
- 四件套 CR 保持：R14_COMMON 1081，台账 337，LEAD_LOCK 137，看板 0，归档 2952。无动态取证、无 FACT_INDEX 改动、无孤儿进程。
## R360 (2026-12-06) Blitter RTTI 布局证伪与相邻全局计数/基址语义
- 2181 HY4 free 80 轮申请：_r360/cardA，H2。Blitter vt-8=0x00491490，vt-4=0x007FF4C8，vt+0=0x00499CC0；常见 COL/type descriptor 双槽布局不成立，五个 vfunc 字匹配。
- 2182 HY4 free 80 轮申请：_r360/cardB，H1。0x77c940 清零 0x00b76980/84/88 并调用 0x7c978a；0x77c960 按有符号计数与 dword 基址消费，lea 采用 scale-4，jl 回边，末尾清零计数槽。
- lead 复算 30/30 与 7/7 PASS；审计 2183 deepseek REJECT 8 PASS 1 FAIL，唯一 FAIL 为审计卡写错 col_va，主会话复算确认。
- 卫生：CR 保持，门禁/FACT_INDEX 未改，无 gamemd 启动、无整段 detail、无动态推断、无孤儿进程。

## R361 (2026-12-06) 具体类 RTTI 布局再证伪与全局数组基址语义确认
- 2185 HY4 free 申请 80 轮实际 16 轮：_r361/cardA，H2。?$BlitPlainXlat@E 的 vt-8=0x00491560、vt-4=0x007FEFB8 等于 col_va，type_descriptor_va 六个偏移均无匹配，五个 vfunc 字全部匹配；常见布局不成立。
- 2186 HY4 free 申请 80 轮实际 15 轮：_r361/cardB，H1。0x77c960 以 [eax+esi*4] 索引 0x00b76988 并调用 0x7b46f0；0x7b46f0 读写 dword ptr [esi]；0x7c978a 不访问三个链上全局。精确计数 114/16/38/336/910，两个假目标 0。
- lead 复算 CHECKS 52 PASS 52 FAIL 0。
- 卫生：CR 保持，门禁/FACT_INDEX 未改，无 gamemd 启动、无整段 detail、无动态推断、无孤儿进程。


## R362 (2026-12-06) 非 Blitter 类 RTTI 布局证伪与数组槽清除语义确认
- 2188 HY4 free 申请 80 轮，卡内 11 轮、harness 23 轮：_r362/cardA，H0。844 个合格非 Blitter 类中字典序最小者 ?$CComObject@VCChatEventSink@@@ATL 的 vt-8=0x00000000、vt-4=0x0080E750，不等于 col_va 0x0080E750 与 type_descriptor_va 0x0084A8C8；五个 vfunc 全匹配，vtable xref 2，其余与目标假控制 0。
- 2189 HY4 free 申请 80 轮，卡内 22 轮、harness 32 轮：_r362/cardB，H1。0x77c960 以 [eax+esi*4] 索引 0x00b76988 并在 0x77c974 调用 0x7b46f0；0x7b46f0 读 dword ptr [esi]、写 dword ptr [esi], 0。精确计数 30/12/791/1，两个假控制 0。
- lead 独立复算 CHECKS 77 PASS 77 FAIL 0。
- 卫生：CR 保持，门禁/FACT_INDEX 未改，无 gamemd 启动、无整段 detail、无动态推断、无孤儿进程。

## R363 (2026-12-06) 非 Blitter 类 RTTI 布局再证伪与通用槽清除原语确认
- 2191 HY4 free 申请 80 轮，实际 7 轮：_r363/cardA，H0。844 个合格非 Blitter 类中 A1 VCDownloadEventSink、A2 VCNetUtilEventSink、A3 DynamicVectorClass@G 的 vt-8 均不等于 col_va、vt-4 均不等于 type_descriptor_va；五个 vfunc 全匹配，元数据槽、vfunc 与假控制 xref 均 0，vtable 2/2/3。
- 2192 HY4 free 申请 80 轮，实际 13 轮：_r363/cardB，最终 H1。0x7b46f0 精确操作数引用 792，原始 E8/E9 目标编码 908，解码 call/jmp 站点 791；21 个 scale-4 全局基址 LEA 跨 15 个基址，0x00b76988 出现 1 次；0x7b46f3 读、0x7b4702 清、0x7b4709 返回。中间版本因四元组误解包产生的 H2 误判已纠正。
- lead 独立复算 CHECKS 72 PASS 72 FAIL 0，含 75 行支撑指令与 34 行 scale-4 LEA 逐字节校验。
- 卫生：CR 保持，门禁/FACT_INDEX 未改，无 gamemd 启动、无整段 detail、无动态推断、无孤儿进程。

## R364 (2026-12-06) 非 Blitter 类 RTTI 布局再证伪与槽清除原语基址映射裁定
- 2194 HY4 free 申请 80 轮，实际 15 轮（harness 计 30）：_r364/cardA，H0。840 个排除后合格类中 B1 DynamicVectorClass@H、B2 @I、B3 @K、B4 @N 的 vt-8 均不等于 col_va、vt-4 均不等于 td；五个 vfunc 全匹配；元数据槽、vfunc、假控制 xref 均 0，vtable 26/5/1/1，对照类 2。
- 2195 HY4 free 申请 80 轮，实际报告 17 轮：_r364/cardB 最终 JSON 记录 792 精确引用、791 解码站点、15 个 scale-4 基址；精确符号相等仅 0x00b76988，其余未解析。三处未解析基址 0x00b73700/0x00b73710/0x00b73ab0 的 lea ecx,[eax+esi*4] 加 call 0x7b46f0 切片逐字节一致。
- lead 拒绝 H3 改判 H2：per_row_byte_match false 是行字节标注缺陷，独立反汇编干净；过期 report.md 的 797 与最终 JSON 792 不符。lead 复算 CHECKS 150 PASS 150 FAIL 0，R363 复算重跑 72/72 PASS。
- 卫生：归档最早 2 段后看板 251 行；CR 保持，门禁/FACT_INDEX 未改，无 gamemd 启动、无整段 detail、无动态推断、无孤儿进程。
## R365 (2026-12-06) RTTI 间接布局全量裁定与槽清除原语跳转分类
- 问题一：988 条类记录是否实现常规 MSVC RTTI 布局。任务 2197/2199（HY4 free，80 申请，17/12 harness 轮，15/12 自报轮）判 H2；主会话复算 69/69 PASS。954 条三 VA 可映射、34 条无效；H1 为 0/954；三链 vt-4==COL、COL+12==TD、TD+0==0x7f9594 为 866/954（90.7757%），余下 88 类仍为 COL 形态链，TD+8 签名 952/954，vt-8 为代码地址 790/954、为 0 者 4/954。
- 问题二：0x7b46f0 的 25 jmp 与 1 push 引用是否为尾调用。任务 2198/2200（HY4 free，80 申请，26/1 harness 轮，20/8 自报轮；2200 OVERTIME 12.8 分钟对 8 分钟预算）判 H2；主会话复算 188/188 PASS。精确引用 792=766 call+25 jmp+1 push；25 个 jmp 全为 E9，24 个薄跳板、1 个 ret/nop 后，push 为数据型立即数参数，假控零命中，26 站点字节/detail 往返全匹配。
- 卫生：看板先归档最早 2 段再追加；四件套写入使用 wx 备份和 sha/CR 断言；无启动、无整段 detail、无动态值、无孤儿进程，门禁/FACT_INDEX 未改。证据 _r365/。
## R366 (2026-12-06) RTTI 残额 COL 别名证伪与 E9 薄跳板共享调用裁定
- 问题一：88 条 residual 的 vt-4 目标是否为已记录 COL 别名。任务 2202（HY4 free，80 申请，15 harness/13 自报轮，OVERTIME 2.63 分钟对 2 分钟预算）判 H3；主会话复算 20/20 PASS。954 有效记录中三链 866，88 条 residual 的 88 个互异 vt-4 dword 对三类已记录 COL 集合均 0 命中，但 88/88 为 COL 形态链，裁定未记录结构而非别名。
- 问题二：24 个 E9 薄跳板的调用方与全局基址。任务 2203（HY4 free，80 申请，46 harness/24 自报轮，OVERTIME 14.78 分钟对 2 分钟预算）判 H1；主会话复算 44/44 PASS。792=766+25+1；24 薄跳板各不相同全局基址、各有 push 地址引用、无直接 call，共享辅助函数 0x7c978a。主会话更正 51 为重叠窗口原始次数；唯一窗口内调用 27，全段严格序列 16。
- 卫生：四件套 wx 备份与 sha/CR 断言；看板 249+6=255 行不归档；无启动、无整段 detail、无动态值、无孤儿进程，门禁/FACT_INDEX 未改。证据 _r366/。
## R367 (2026-12-06) 残额 COL 结构邻域裁定与共享辅助函数字节解码
- 问题一：88 个未记录 COL 形 X 是嵌入基类槽还是独立描述符。任务 2205（HY4 free，80 申请，30 harness/21 自报轮，7.37 分钟未超 8 分钟）判 H3；主会话复算 38/38 PASS。954 有效、866 H2、954 链、88 residual、0 失败链；48/88 X 在 +/-64 COL 邻域，6/88 bases 解析 owner，0/88 等于 vtable-4，94 处原始 xref 中 0 处在邻域。分类 6 embedded、39 separate、43 inconclusive；separate 不等于证明独立分配，见 _r367/lead/CARD_A_LEAD_NOTE.md。
- 问题二：共享辅助函数 0x7c978a 函数体与调用方边界。任务 2206（HY4 free，80 申请，36 harness/12 自报轮，OVERTIME 9.05 分钟对 8 分钟）判 H1；主会话复算 41/41 PASS。792=766+25+1 假控零；24 薄跳板/24 全局基址/24 push 站点；全段 280 处 helper 调用、窗口内 27 唯一、16 严格序列；helper 体 91 指令、1 间接调用、10 栈参数引用；43/43 边界精确，32 unique/8 shared/3 inconclusive，vfunc 交叉核对全未解析。
- 卫生：四件套 wx 备份与 sha/CR 断言；看板 253+6=259 行不归档；无启动、无整段 detail、无动态值、无孤儿进程，门禁/FACT_INDEX 未改。证据 _r367/。
## R368 · 2026-12-06 · helper 残点 ABI 与 primitive push 定性

- Inputs: invariants OK (R14 1081, LEDGER 337, LEAD_LOCK 137, BOARD 0, ARCHIVE 2952), board 257 lines, MAX_SUBAGENTS 3/4.
- Executors: 2208 task A (80 requested, 27 harness turns, OVERTIME 11.8m vs 8m budget) H1, _r368/cardA; 2209 task B (80 requested, 58 harness turns, 7.38m) H1, _r368/cardB.
- Lead: _r368/lead/lead_recompute.py 39/39 PASS, hashes pinned, raw E8 11 / lite 7 desync documented, card hash typo corrected.
- Static only: no gamemd launch, no whole-text detail, no gate/FACT_INDEX edits, no orphan processes.
- Next: gate C11/C7/C20 second priority; FACT_INDEX F23/F35 only when source TSVs exist.
## R369 · 2026-12-06 · pushed VA 资源体定性

- 问题：0x77b8c0/0x77c9c0/0x77ced0 是否为 0x7c978a helper 的回调 thunk 或 C++ 虚表。判词 H1：三者全部落在 .rsrc 资源体，0x77b8c0 是 UTF-16LE "ename"，不构成代码指针表，符号库近邻为空；同 ABI 不能升级为对象模型。
- 更正口径：编码 push 点为 RVA 0x37b8a8/0x37c9a2/0x37ceb2，0x37b8ad 的 direct call 目标 RVA 0x3c978a；无整段 detail，仅按 32/40 字节窗口 capstone-lite 解码。证据 _r369/lead/lead_recompute_resources.txt，未动门禁和 FACT_INDEX，无启动/动态推断/孤儿进程。
## R370 · 2026-12-06 · 资源叶归属与 E8 扫描器伪失步裁定

- 任务号：2212（HY4-free 执行，申请 80 轮 / 实际 24 轮）交付资源叶与 helper ABI；2213（HY4-free 执行，申请 80 轮 / 实际 34 轮）交付 E8 站点逐字节分析；2214（deepseek 跨家族审计，8 轮）交付 5 项复核及扫描器伪失步修正。
- 结论：三枚 push 值按 RVA 命中唯一 .rsrc 叶（type 16/3/14，lang 1033），helper 0x7c978a 按字符/字符串语义处理首个栈参数，不升级虚表或对象模型。raw E8 11 处调用 0x40afd0 均为真实调用；分块 disasm_lite 的 7 处是提前静默停止造成的漏计，非字节层失步。
- 复算：主会话 _r370/lead/lead_recompute.txt 共 42 项，42/42 PASS；审计结论已按规则 D 由主会话独立复算确认。未启动 gamemd.exe，未用整段 detail，无动态推断，未改门禁/FACT_INDEX，无孤儿进程。
## R371 · 2026-12-06 · 0x7c970c 整数登记与压入值 VA 裁定

- 任务号：2216（HY4-free 执行，申请 80 轮 / 实际 48 轮）交付 0x7c970c 参数流；2217（HY4-free 80/14）交付资源字节窗口但前提错误；2218（deepseek 跨家族审计 65/12）按规则 D 复算 4/5 通过。
- 结论：0x7c970c 仅 mov eax,[esp+8] 取整数、mov [ecx],eax 写数组、add [0xb78bbc],4 扩容并返回原值，零参数派生解引用；压入值按 VA 为 .text 代码地址（OleUninitialize IAT 跳转与两处全局数组循环），按 RVA 落 .rsrc 是巧合，不构成资源/虚表/对象模型证据。
- 复算：主会话 _r371/lead/ 共 37 项 37/37 PASS；看板归档 R323AB/R323AC 两段（260→248 行）后追加本轮至 252 行。未启动 gamemd.exe、未用整段 detail、无动态推断、未改门禁/FACT_INDEX、无孤儿进程。
## R372 · 2026-12-06 · dword 数组消费者与登记代码入口

- 任务号：2220（HY4-free 执行，申请 80 轮 / 实际 34 轮，OVERTIME 13.7min）交付 H1 消费者；2221（HY4-free 80/21，OVERTIME 20.52min）交付 H1 登记入口。
- 结论：数组内容作为可调用地址逐项间接调用；0x7cbe6d mov eax,[esi] → 0x7cbe73 call eax，0x7cbee4 为第二步代码。三个登记 VA 均为真实代码入口，非资源数据。
- 复算：主会话 _r372/lead/FINAL_VERDICT.md 并 75/75 PASS；看板 253→258 行，四件套 CR 保持。未启动 gamemd.exe、未用整段 detail、无动态推断、未改门禁/FACT_INDEX、无孤儿进程。
## R373 · 2026-12-06 · 注册表调用方与参数来源静态定界

- 任务号：2223（HY4-free 申请 80 / 实际 36 轮，三项不变量 FAIL，结论未采信）、2224（HY4-free 申请 80 轮，最终 H2）；主会话独立复算 32/32 PASS。
- 结论：8 处 E8 指向 0x7cbec1/0x7cbeca/0x7cbed3，消费体为多调用方共享体；337 次登记调用中 296 个绝对 VA 代码入口、4 个 0x7fff 寄存器值、37 个 unclassified，零数据全局或 API 结果来源。
- 卫生：看板归档最早两段（258→217 行）后追加本轮至 221 行，四件套 CR 保持；未启动 gamemd.exe、未用整段 detail、无动态推断、未改门禁/FACT_INDEX、无孤儿进程。

## R374 · 2026-12-06 · 注册表未分类站点与入口 VA 双重精化

- 任务号：2226（HY4-free 申请 80 轮，产物齐全但 wait 输出为空、实际轮次未回收）、2227（HY4-free 申请 80 / 实际 11 轮）；主会话独立复算 39/39 PASS。
- 结论：41 个站点为 39 push_imm / 1 global_load / 1 no_explicit_argument，4 个 0x7fff 寄存器值均来自 mov eax,0x7fff；0x7b009f 的参数由主会话重同步纠正为 0x7b0090 push 0x7b00b0。280 个唯一登记入口 VA 首指令 220 mov/52 ret/7 push/1 jmp，276/280 在指令起点，零 vtable/RTTI 结构，判为异构回调清单。
- 卫生：看板 223 行无需归档，追加后 228 行；四件套 CR 保持 1081/337/137/0，归档 CR=2952；未启动 gamemd.exe、无整段 detail、无动态推断、未改门禁/FACT_INDEX、无孤儿取证进程。


## R375 · 2026-12-06 · 0x7cbe1c 上游参数内联化与登记入口边界复核

- 任务号：2229（HY4-free 申请80/回收33轮，H2，无 OVERTIME）、2230（HY4-free 申请80/回收26轮，H3，OVERTIME 8.57min vs 8min）；主会话独立复算 85/85 PASS。
- 结论：四个 0x7cbe1c 上游调用无共享数据全局，arg3 内联 0/0/1/1 并在 callee 0x7cbe3e 测试、0x7cbe54 分支；52 个 ret-first 入口中 16 个具前后 ret ≤64 字节，R374 四个中途落点只有 0x648340 为真内部字节，0x6291d0/0x62d760 为精确指令起点。
- 卫生：看板 228 行无需归档，追加后 231 行；四件套 CR 保持 1081/337/137/0，归档 CR=2952；未启动 gamemd.exe、无整段 detail、无动态推断、未改门禁/FACT_INDEX、无孤儿取证进程。

## R376 · 2026-12-06 · 0x7cbe81/0x7cbe92 分支臂语义与中途落点 owner 复核

- 任务号：2232（HY4-free 申请80/回收13轮，H2，无 OVERTIME）、2233（HY4-free 申请80/回收32轮，H3，OVERTIME 11.6min vs 8min）；主会话独立复算 44/44 PASS。
- 结论：两臂压入 .data 区间边界并调用共享回调遍历器 0x7cbed3，判状态清理/callback-chain termination；E8 实际位置 0x7cbe8b/0x7cbe9c 修正卡面 +2。0x648340 内部字节、0x6291d0 与 0x62d760 精确起点三标签均可从原始字节复现，三处零直接 E8 xref、零符号命中。
- 卫生：看板 235 行无需归档，追加后保持 <=300；四件套 CR 保持 1081/337/137/0，归档 CR=2952；未启动 gamemd.exe、无整段 detail、无动态推断、未改门禁/FACT_INDEX、无孤儿取证进程。

## R377 · 2026-12-06 · 0x7cbed3 回调遍历器与 0x7cbeca 诊断路径分离

- 任务号：2237（HY4-free 申请80/回收17轮，H2，无 OVERTIME）、2236（HY4-free 申请80/回收28轮，OVERTIME 12.67min，因地址平移误用弃用）、2238（HY4-free 申请80/回收10轮，H2，无 OVERTIME）；主会话独立复算 50/50 PASS。
- 结论：两臂调用的 0x7cbed3 是 dword 数组回调遍历器，.data 区间为零开头指针数组而非字符串；字面 0x7cbea8/0x7cbecb 汇聚到 0x7cbeca -> 0x7cda56 的 IAT 间接调用，与 0x7cced3 -> 0x7ccc6a 的诊断格式化族分离。
- 卫生：看板 241 行无需归档，追加后保持 <=300；四件套 CR 保持 1081/337/137/0，归档 CR=2952；未启动 gamemd.exe、无整段 detail、无动态推断、未改门禁/FACT_INDEX、无孤儿取证进程。

## R378 · 2026-12-06 · 回调表入口与 IAT 锁释放链

- 任务 2240/2241（HY4-free，80 申请 / 17 与 9 实耗，harness 23/14，无 OVERTIME）交付：四个回调表指针均精确入口（前导 0xc3 ret、三类首指令形态、零直接 xref，判 H2）；IAT 0x7e11ec 解析为 KERNEL32.dll!LeaveCriticalSection，0x7cda56 用 [eax*4+0x87c2a8] 索引 lock 槽，0x7cbecc 压入索引 0xd 调用，71 个直接调用者经字节 E8 扫描确认，判 H1。
- 主会话 _r378/lead/lead_recompute.py 63/63 PASS，FINAL_VERDICT.md 落盘。CardA 首轮 sweep 控制失步后自修正 25/25 PASS；CardB 自修正控制后 14/14 PASS。
- 四件套 wx 备份 + SHA/CR 断言写入，五项 CR OK(1081/137/337/0/2952)，看板 247→253 行。未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。


## R379 · 2026-12-06 · 回调调用者族分离与有界临界区锁数组

- 任务号：2243（HY4-free 80 申请 / harness 29 轮 / 自报 13，H2，无 OVERTIME）、2244（HY4-free 80 申请 / harness 51 轮 / 自报 19，H1，OVERTIME 15.93min vs 8min）；主会话独立复算 28/28 PASS。
- 结论：0x7cbed3 四调用者分属两函数族，BSS 全局读写在第三族，否定单一 owner（H2）；0x87c2a8 为有界 48 槽临界区指针数组，稀疏预载 + 懒初始化（H1），teardown 上界 0x87c368，71 个 LeaveCriticalSection 直接调用者。
- 次优先门禁复测：check_disc.py 现态 2 FAIL（C16 348/350、C16b 249 未钉节），C11 十二永不 FAIL id 与 C7 三死分支、C20 realpath 一致均确认。
- 卫生：看板追加后 <=300 行；四件套 CR 保持 1081/337/137/0，归档 CR=2952；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。

## R380 · 2026-12-06 · 相邻指针表族分离与 BSS 全局四函数族

- 任务 2246（S380-R380-A，HY4-free 80 申请 / harness 45 轮 / 自报 20，无 OVERTIME）：0x815da4/0x815da8/0x815dbc 由 0x7cbdaf 族两次调用 0x7cbed3 注册，边界 [0x815da8,0x815dbc) 与 [0x815da4,0x812000)；0x815dc0/0x815dd4 由 0x7cbe1c 族两臂以 [0x815dc0,0x815dd0) 与 [0x815dd4,0x815ddc) 注册同一 walker，判 H2 不同族。0x7caed3 不是同一 walker；0x815de8 起为 RTTI/ASCII 区，不在任何注册范围。
- 任务 2247（S380-R380-B，HY4-free 80 申请 / harness 40 轮 / 自报 20，无 OVERTIME）：0xb78bac/0xb78bb0 的 39 个原始 dword 命中全部重同步 detail 解码，落在 0x7cca34/0x7ccb2e/0x7ccf44/0x7ccffc 四个 ret 边界函数组（2/29/1/7 次访问），与四个 walker 调用点零交集，无统一 esi/edi owner，判 H2 共享全局状态。
- 主会话 _r380/lead/lead_recompute.py 68/68 PASS，独立复算控制字节、表 dword、五个唯一 push 点、walker 差异、39 行 detail、四函数起点、17 个 E8 引用计数与 7 项负控。
- 卫生：看板归档 R332/R333 两段后追加本轮；五项 CR 保持 1081/337/137/0/2952，归档 CR 不变；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。

## R381 · 2026-12-06 · walker 注册前对象链与四族参数形状

- 任务 2249（S381-R381-A，HY4-free 80 申请 / harness 8 轮 / 自报 7，无 OVERTIME）：0x7cbdaf 族用 [0x87beb8]/[0x812000] 链压 0x815dbc/0x815da8/0x815da4 并于 0x7cbdc4/0x7cbdd3 调 walker；0x7cbe1c 族用 [0xb78204]/[0xb78bc0]/[0xb78bbc] 链压 0x815dc0/0x815dd4 并于 0x7cbe8b/0x7cbe9c 调同一 walker；无共同对象或字段来源，判 H1 独立链。
- 任务 2250（S381-R381-B，HY4-free 80 申请 / harness 13 轮 / 自报 12，无 OVERTIME）：0x7cca34/0x7ccb2e/0x7ccf44/0x7ccffc 四族为 cdecl 格式说明符处理流水线，BSS 0xb78bac/0xb78bb0 读写为格式状态标志（39 处 detail 确认，6 个直接 E8 引用确认），无函数指针/事件码派发，判 H1。
- 主会话 _r381/lead/lead_recompute.py 24/24 PASS：SHA256、8 组正控字节、5 个唯一 push、4 个 walker 调用、19/20 个 BSS 访问 detail 重同步、四族 E8 引用、负控与产物交叉核验。
- 卫生：看板归档 R334/R335 两段后追加本轮；五项 CR 保持 1081/337/137/0/2952，归档 CR 不变；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。

## R382 · 2026-12-06 · 0x87beb8 静态回调表与 0x87c2a8 索引判据

- 任务 2252（S382-R382-A，HY4-free 80 申请 / harness 3 轮 / 自报 2）未产出证据，按免费卡失败规则退避后同卡重试；任务 2254（harness 19 轮 / 自报 15，无 OVERTIME）交付 H1：0x87beb8 是 .data raw-mapped 静态 dword 表，前三项 0x7c8f46/0x7c8f5d/0x7c8f5d 指向 .text 代码，0x7cbdaf detail 解码为 mov eax,[0x87beb8]/test/je/call eax，随后压 0x815dbc/0x815da8 并调 walker 0x7cbed3。
- 任务 2253（S382-R382-B，HY4-free 80 申请 / harness 47 轮 / 自报 21，无 OVERTIME）交付限定 H2：0x87c368 - 0x87c2a8 = 0xc0 = 48*4，InitializeCriticalSection/LeaveCriticalSection 结构成立；但 71 个消费调用点中 detail 索引 {1,2,3,9,11,13,17,18,19,25,27} 不全在文件映像非零槽 {1,9,13,17} 内，否证“四槽即唯一使用索引”的字面 H1。
- 主会话 _r382/lead/lead_recompute.py.out.json 31/31 PASS：SHA256、段表、9 组正控、负控、Card A 8 dword 与 mov/test/call eax、Card B 48 槽/边界/IAT/71+55 调用点、两卡 verdict 与不变量；0x812000 校正为 0x7cbdce push 而非 cmp。
- 卫生：看板超 260 行时先归档最早两段再追加本轮；五项 CR 保持 1081/337/137/0/2952，归档 CR 不变；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。

## R383 · 2026-12-06 · 0x87beb8 回调入口属性与 0x87c2a8 文件映像外索引溯源

- 任务 2256（S383-R383-A，HY4-free 80 申请 / harness 16 轮 / 自报 15，无 OVERTIME）交付限定 H1：0x7c8f46 在首个 ret 前解码为 call 0x7c8f5e / call 0x7ceaff / mov [0xb781a0],eax / call 0x7ceaaf / fnclex / ret，其首个 callee 0x7c8f5e 写 [0x87c4d4]=0x7ceb82；0x7c8f5d 自身是单条 ret。零格式串 push、零 printf 类调用，判低层 thunk 加空回调，拒绝日志回调 H2 与不可判 H3。
- 任务 2257（S383-R383-B，HY4-free 80 申请 / harness 33 轮 / 自报 22，无 OVERTIME）交付 H1：0x7cda56 的 71 个直接 E8 调用点与 0x7cd9f5 的 55 个调用点全部 detail 验证；立即数索引 {1,2,3,9,11,13,17,18,19,25,27} 的 7 个文件映像外索引全在 [0,47] 内，每个调用点有界窗口均含到 0x7cd9f5 的直接 E8；唯一缩放表达式为 base 0x87c2a8/scale 4/零偏移，判同一惰性初始化种群，拒绝第二表 H2 与不可判 H3。
- 主会话 _r383/lead/lead_recompute.py.out.json 31/31 PASS：SHA256、段表、9 组正控、负控、两入口逐指令和 callee 全局写入、71/55 E8 集合、索引严格相邻验证、7 个额外索引上游初始化器 E8、两卡 verdict 与不变量。复算中修正了主脚本自身段名解析/E8 VA 映射/十进制立即数解析错误，修正后无反例。
- 卫生：看板超 260 行时先归档最早两段再追加本轮；五项 CR 保持 1081/337/137/0/2952，归档 CR 不变；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。

## R384 · 2026-12-06 · 0x7ceaff API 探测与 0x7cda56 残留索引溯源

- 任务 2259（S384-R384-A，HY4-free 80 申请 / harness 20 轮 / 自报 9，无 OVERTIME）判 H1：0x7ceaff 以 push KERNEL32 / call dword [0x7e1240] / push IsProcessorFeaturePresent / push eax / call dword [0x7e1250] / call eax 做 API 解析，两个 IAT 由 PE 导入表解析为 KERNEL32.dll!GetModuleHandleA 与 GetProcAddress；0x7ceaaf 的两个立即数 0x30000/0x10000 是 x87 精度控制 mask/value，经 0x7cbf49 掩码后由 0x7cbf14 执行 wait/fnstcw/fldcw 链，非分配 size 参数；全局读点 0x7cef82 cmp dword [0xb781a0],1 与 0x7ce687/0x7d2597/0x7dd8ea call dword [0x87c4d4] 均 detail 验证。零 .rdata 格式串与 printf 类调用。
- 任务 2260（S384-R384-B，HY4-free 80 申请 / harness 13 轮 / 自报 9，无 OVERTIME）判 H3：71 个 0x7cda56 E8 调用点中 70 个的 96 字节回看窗口无 0x87c2a8/0x87c368 字面；其中 19 个窗口无到 0x7cd9f5 的直接 E8；初始化器 0x7cd9f5 为按索引 cmp/lea 加递归调用，无 48 槽上界常量。有界证据不足以判同一初始化种群，也无第二表字节证据。
- 任务 2261（deepseek 跨家族审计，11 轮，只读）复算确认上述 8 个子项全部 PASS，并独立提出两处措辞更正：FPU 位于 0x7cbf49→0x7cbf14 包装链而非 0x7ceaff 本体；0x30000/0x10000 为精度控制 mask/value 而非 size 参数。主会话 _r384/lead/lead_recompute.py 53/53 PASS，含 0x7cef82 7 字节整指令与 0x7cef83 伪指令对照、0x7c8aaf/0x7c8de1/0x7c940d 重同步、19/70 窗口计数与负控。
- 卫生：五项 CR 保持 1081/337/137/0/2952；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。

## R385 · 2026-12-06 · 0xb781a0 读点守卫与 0x7cda56 残留站点局部 H2

- 任务 2263（S385-R385-A，HY4-free 80 申请 / harness 27 轮 / 自报 18，无 OVERTIME）判限定 H1：0x7cef82 cmp dword [0xb781a0],1 经 0x7cef89 je 守卫 0x7cef8f 直接 call 0x7d86d1；全文件 raw a081b700 两处为 0x7c8f50 写与 0x7cef82 读；0x7ceb20 call eax 由 GetProcAddress(IsProcessorFeaturePresent) 解析，零 .rdata 格式串与 printf 类调用。
- 任务 2264（S385-R385-B，HY4-free 80 申请 / harness 43 轮 / 自报 7，[OVERTIME: 实测 16.02 分 vs 预算 8.0 分]）判 H2 但主会话复算降级为局部 H2：71/55/19 站点计数正确，三处替代基址中 0x80a43d78ffffff00 与 0x836402fc00 分别实为 0x7cdc4a/0x7d4b2c 的 and 指令而非索引表达式，仅 0x7d947c lea ecx,[ebx*4+0xb78a80] 在残留站点 0x7d94b5 前窗成立。
- 主会话 _r385/lead/lead_recompute.py 48/48 PASS，含 0x7cef82/0x7ceb20 逐字节、IAT、19/71/55 计数、BSS 无 raw 与负控。
- 交叉家族审计任务 2265（deepseek 只读 14 轮）判 A1/A2/A4/B1/B2/B4 PASS、A3 QUALIFIED、B3 FAIL，主会话复算采纳。
- 卫生：看板 266 行先归档最早两段至 255 行再追加本轮；五项 CR 保持 1081/337/137/0/2952，归档 CR 不变；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。
