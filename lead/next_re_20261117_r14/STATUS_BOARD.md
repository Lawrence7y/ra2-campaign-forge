## R435（2026-12-06）清表调用方参数来源 H2 与 FACT_INDEX V658 只读治理
- 任务2440(HY4-free 请80/实际14轮2.37min无OVERTIME)：0x4A837F 入口在回看窗外，this 来自全局/数组写栈槽 [esp+0x10]，无 0x431b80 构造族，call 后不读同槽；H2 主 + H3 入口与 0x47ADA0 限定。
- 任务2441(HY4-free 请80/实际5轮3.3min无OVERTIME)：0x6BEA61 无 0x431b80/栈槽写，ecx 末写 0x87F7E8，调用方对八全局逐个清零；H2 异族复用 + 入口 H3 限制。
- 任务2442(治理 请80/实际18轮2.52min无OVERTIME)：V657 sha54ba09d8/571709B/75 物理行，13 行不齐 59–71 须人工裁定 0 机械补齐；V658 候选仅 F01 内容追加、非格式治理；不升版、不补底数。
- 主会话复算 34/34 PASS；C16 重钉；看板先归档 R384/R385 两段；未改 EXE/FACT_INDEX、未启动 gamemd.exe、无孤儿。
## R436 · 2026-12-06 · 0x47ADA0 零 ecx 写 H1 与 0x43AE50/0x6D0270 释放解耦 H2；复算 39/39 PASS
- 2444 Card A（HY4-free 请80/实4轮2.55min）：0x47ADA0 17B 叶子，入口→ret 0x47ADB0 零 ecx 写/push/pop，ecx 保持；写全局 0x89e414/0x89e418；0x4A837F this 跨调用链成立 H1，因果方向静态不可判。
- 2445 Card B（HY4-free 请80/实5轮1.73min）：0x43AE50→0x7C8B3D、0x6D0270→0x6A5BF0 两释放调用方无 0x431b80 构造族、无 eax 栈槽传播、无同对象重读，判 H2 解耦。
- 主会话规则 D 复算 _r436/verify_cards.py 39/39 PASS；四件套写入 wx 备份+sha/CR 断言；C16 floor724 重钉；门禁 exit=0；未改 EXE/FACT_INDEX、未启动 gamemd.exe、无孤儿。
## R437 · 2026-12-06 · 0x7C8B3D cdecl 调用约定 H1 与 0x7C93E8 单参数释放体 H1
- 2447 Card A（HY4-free 请80/实7轮2.18min）：4499 个 E8 命中点；10 样本 push 紧邻 9/10、栈恢复 10/10、不确定 0/10，判 H1，非全量证明。
- 2448 Card B（HY4-free 请80/实8轮2.48min；卡内自报5轮）：0x7C93E8 47 字节、[esp+8] 单参数、4 个 E8、ret C3，判 H1 单参数 cdecl 释放体。
- 主会话复算 17/17 PASS；四件套 wx 备份+sha/CR 断言写入；C16 floor725 重钉；未改 EXE/FACT_INDEX、未启动 gamemd.exe、无孤儿。
## R438 · 2026-12-06 · 0x7C93E8 下游四释放子调用 H2 与 0x7E127C 只读指针槽 H1
- 2450 Card A（HY4-free 请80/实13轮3.33min）：4 下游 E8 目标 0x7CD9F5/0x7CF7BD/0x7CF7E8/0x7CDA56，紧邻实参 push 9、push esi、push esi+eax、push 9；esi 无中间改写；3/4 非 esi 派生判 H2；E8 命中 55/3/3/71=132。
- 2451 Card B（HY4-free 请80/实5轮1.9min；卡内自报3轮）：0x7E127C 实落 .rdata 只读，静态 dword=0x00410C64 指向 .text，相邻 17 dword 常量表；6 条 xref（读1/call4/jmp1，写0），偏 H1，H3 未排除。
- 主会话复算 31/31 PASS；四件套 wx 备份+sha/CR 断言写入；C16 floor726=2580 重钉；未改 EXE/FACT_INDEX、未启动 gamemd.exe、无孤儿。
## R439 · 2026-12-06 · 0x7CD9F5 cdecl H1 与 0x7E127C 读取槽 ebp 双调用 H1
- 2453 Card A（HY4-free 请80/实12轮2.93min）：0x7CD9F5 97B/37 指令，首 ret 0x7CDA55 C3，入口 [ebp+8] 单参；H2 三判据排除；E8 指向该函数 55 处。
- 2454 Card B（HY4-free 请80/实4轮2.45min）：0x7CF6F7 实测 8B 2D（纠 A1 卡面偏差）；边界内 ebp 两处 FF D5 call（0x7CF733/0x7CF751），0x7CF75F pop ebp、首 ret 0x7CF761；FF D5=616/FF E5=16。
- 主会话 _r439/verify_cards.py 25/25 PASS；四件套 wx 备份+sha/CR 断言；C16 floor727 重钉；未改 EXE/FACT_INDEX、未启动 gamemd.exe、无孤儿。
## R440 · 2026-12-06 · 0x7C9430 cdecl H1 与 0x7CF7E8 下游字段 RMW H2
- 2456 Card A（HY4-free 请80/实23轮3.88min）：0x7CDA0E push 0x18→0x7C9430，入口 ff35c482b700ff742408e80300000059、唯一栈参 [esp+4]、首 ret 0x7C9441 c3、体 0x12B/6 指令、无 ecx this；H1；E8 54、伪目标 0。
- 2457 Card B（HY4-free 请80/实25轮3.03min）：0x7CF7BD 纯叶子 H1（43B/14 指令、内存写 0）；0x7CF7E8 扩展首 ret 0x7CFB12、0x180 窗口内 RMW 94 候选（0x7CF85F/0x7CF863/0x7CF881/0x7CF94D 字节实测），H2；调用方 0x7C93F9/0x7C9406。
- 主会话 _r440/verify_cards.py 41/41 PASS；四件套 wx 备份+sha/CR 断言；C16 floor728 重钉；未改 EXE/FACT_INDEX、未启动 gamemd.exe、无孤儿。
## R441 · 2026-12-06 · 0x7CF7E8 调用方双参装配尾部写回 H1 与 0x7C9442 多参 cdecl H2
- 2459 Card A（HY4-free 请80/实15轮2.22min）：0x7C93E9 mov esi,[esp+8]、0x7C93F9 call 0x7CF7BD→eax；0x7C9404 push esi、0x7C9405 push eax、0x7C9406 e8dd630000→0x7CF7E8；[ebp+8] 九处重读、0x7CFB03 a3908bb700 与 0x7CFB08 8935888bb700 写全局，首 ret 0x7CFB12 c3，判持久对象写回 H1；E8 命中 3、伪目标 0。卡面 0x7CB12 未映射、尾窗起点非边界误解码经主会话纠正。
- 2460 Card B（HY4-free 请80/实17轮1.72min）：0x7C9442 体 44B/16 指令，读 [esp+4]/[esp+8]、pop ecx 清栈、首 ret 0x7C946D c3、ret 前无内存写，判多参 cdecl H2 非 thiscall；E8 命中 2；0xB782C4 字面 3 处全读。
- 主会话 _r441/verify_cards.py 50/50 PASS；看板开工归档 R388/R389 两段至 252 行再追加；四件套 wx 备份+sha/CR 断言；C16 floor729 重钉；未改 EXE/FACT_INDEX、未启动 gamemd.exe、无孤儿。
## R442 · 2026-12-06 · 0xB78B90/0xB78B88 成对状态槽读取侧 H1 与 0xB782C4 标量槽 H2
- 2462 Card A（HY4-free 请80/实17轮2.90min）：函数 0x7D02B0..ret 0x7D038E 同时读 0x7D02BE a1908bb700 与 0x7D02CB 8b0d888bb700，在 0x7D02D9 03480c/0x7D02FA 095008/0x7D030B 83a488c400000000 汇入同一算术链，判成对状态镜像 H1；字面 90=21/88=8，主会话重算桶 20/1/7/1/0，纠正卡面 0xB78B8C 虚构前提与 0x7CFE00 OTHER→READ88。
- 2463 Card B（HY4-free 请80/实11轮2.27min）：0xB782C4 字面 3 处，0x7C9442 体 [esp+4] 仅 cmp -0x20 哨兵与 cdecl 重推、无 LEA/解引用，两 cmp 窗口最近 ret 前无解引用，0x7D342A [eax+0xc] 在 ret 0x7D33FC 之后排除，判标量槽 H2。
- 主会话 _r442/verify_cards.py 49/49 PASS；看板追加后达 260 行触发归档线，先归档 R390/R391 两段至 249 行；四件套 wx 备份+sha/CR 断言；C16 floor730 重钉；未改 EXE/FACT_INDEX、未启动 gamemd.exe、无孤儿。

## R443 · 2026-12-06 · 0xB78B90/88 读取函数上游对象来源 H1 与 0xB782C4 下游语义 H3
- 2465 Card A（HY4-free 请80/实14轮2.05min）：修正边界 0x7D02B0 为上一函数尾、真入口 0x7D02BE；EAX=[0xB78B90]、ECX=[0xB78B88] shl 0xf，0x7D0308 二级解引用 + 0x7D030B 83a488c400000000，无栈参/ecx-this，判全局槽派生基址 H1；0xB78B8C 字面 4 处独立 H2，反控 0xB78B8E 零命中。
- 2466 Card B（HY4-free 请80/实16轮2.35min）：0x7C9442 体 16 指令首 ret 0x7C946D，cmp [esp+4],-0x20 后 JA 无符号短路，两直接调用点 0x7C8E1D/0x7C943A；0x7C946E 16B 对齐结构、0x7D06E8 经 [0xb782c8] 间接回调，主会话纠正 JA 语义后判 H3 混合不升格。
- 主会话 _r443/verify_cards.py 70/70 PASS；看板 249 行未达归档线；四件套 wx 备份+sha/CR 断言；C16 floor731 重钉；未改 EXE/FACT_INDEX、未启动 gamemd.exe、无孤儿。

## R444 · 2026-12-06 · 0x7CF7E8 写回值 H1 与 0x7D0308 二级解引用纠偏 H3
- 2468 Card A（HY4-free 请80/实25轮4.68min）：0x7CFB03 a3908bb700 写 [0xB78B90],eax、0x7CFB08 8935888bb700 写 [0xB78B88],esi；0x7CFB00 mov eax,[ebp+8] 重载，esi=shr0xf 索引；写回值与调用方 0x7C93F9 call 0x7CF7BD 返回值非同一值，判基址+索引 H1，运行期身份 H3。
- 2469 Card B（HY4-free 请80/实16轮3.88min）：0x7D0308 8b4010 = [[0xB78B90]+0x10] 非 eax+0xc；0x7D0302 8b0d888bb700 覆写 0x7D02D9 add ecx 结果，纠正 R443 同一 ecx 链；二级解引用不逃逸但索引受控未闭合判 H3；0xB78B8C 字面 4 处独立槽，反控 0xB78B8E 零命中。
- 主会话 _r444/verify_cards.py 16/16 PASS；看板 254 行未达归档线；四件套 wx 备份+sha/CR 断言；C16 floor 待重钉；未改 EXE/FACT_INDEX、未启动 gamemd.exe、无孤儿。

## R445 · 2026-12-06 · 0x7CF7E8 上游赋值 H2 与状态槽写入完备性 H1
- 2471 Card A（HY4-free 请80/实17轮3.55min）：0x7C93E0 xref=0、0x7C93E8 xref=172；esi 来自 0x7C93E9 mov esi,[esp+8]，eax 来自 0x7C93F9 call 0x7CF7BD 但写回前 0x7CFB00 重载 [ebp+8]；无唯一对象构造链，判 H2 异源/布局等价，H3 身份不升格。
- 2472 Card B（HY4-free 请80/实39轮3.67min）：字面 90=21/88=8/8C=4/虚构8E=0；0xB78B90 四处写者含 0x7CF79C/0x7CFE08/0x7D0387 三处 and 清零，0xB78B88 唯一写 0x7CFB08；FF15/FF25/LEA_ABS 零命中，判状态槽 H1 补强。
- 主会话 _r445/verify_final.txt 30/30 PASS；看板 247 行未达归档线；四件套 wx 备份+sha/CR 断言；C16 floor733 待重钉；未改 EXE/FACT_INDEX、未启动 gamemd.exe、无孤儿。
## R446 · 2026-12-06 · 0x7CF7E8 三调用点同源叶子返回与 C11 现态复核
- 2474 Card A（HY4-free 请80/实31轮2.53min）：0x7CF7E8 直接调用 0x7C9406/0x7D0FD8/0x7D101C；三处 ebp8 实参同源于 0x7CF7BD E8 返回值，0x7CF7F1/0x7CF7F6/0x7CF7FB 字段读取佐证；H1 静态来源同一，运行期身份留 win-main。
- 2475 Card B（HY4-free 请80，wait 报 1 轮/12.22min 带 [OVERTIME] 后台探索超时）：R434 C11 十二 id 仍 12/12 可修缺行，三表 sha 前16一致；C9 描述过期而判据更强，C11b gap=12、9999 反控通过。
- 主会话 _r446/verify_final.txt 61/61 PASS；看板本轮 256 行<=300 未达归档线；四件套 wx 备份+sha/CR 断言；C16 floor733=1360 sha41b8d1e2 已钉；未改 EXE/FACT_INDEX、未启动 gamemd.exe、无孤儿。
- C16 补记：§2.733 C16 口径 1359/1360 B，本轮补 1 B 恢复；未改门禁常量，最终 check_disc.py exit=0。
## R447 · 2026-12-06 · 0x7CF7BD 叶子多源 H2 与 0x7CD9F5/0x7CDA56 独立关系 H2
- 2477 Card A（HY4-free 请80/实49轮3.95min）：0x7CF7BD 叶子 43B/14 指令，两全局装载合成复合边界表达式；三处 0x7CF7E8 调用第二实参载体 esi/ebx 不同源，判 H2，运行期身份不升格。
- 2478 Card B（HY4-free 请80/实18轮2.05min）：0x7CD9F5 97B 分配器返回只写数组项，0x7CDA56 21B 无 E8/无全局读写，xref 55/71，判 H2 独立函数，非分配释放对。
- 主会话 _r447/verify_final.txt 69/69 PASS；四件套 wx 备份+sha/CR 断言；未改 EXE/FACT_INDEX、未启动 gamemd.exe、无孤儿。
- 看板收口：本轮追加后 261 行，按 >=260 规则归档最早 R394/R395 两段至 BOARD_ARCHIVE.md，现 251 行，BOARD_ARCHIVE CR=2952。

## R448 · 2026-12-06 · .rdata 间接槽 H1 与 C11/C16 现态 H1
- 2480 Card A（HY4-free 请80/实3轮）：三个 .rdata 槽值落 .text，全量 72 引用/61 FF15 间接调用（主会话复算纠偏列举上限），判 H1；B78B 两槽零写者判 H2。
- 2481 Card B（HY4-free 请80/实12轮）：门禁 R166 FAIL=0，C11 十二 id gap=12、9999 反控通过，R137 五 FAIL 过期，C16_FLOORS 因新增 2.736 显式重钉 736:1426/sha775fc4c6，门禁 exit=0 且 unpinned=2。
- 主会话 _r448/verify_final.txt 复算 53/53 PASS；四件套 wx 备份+sha/CR 断言；未改 EXE/FACT_INDEX、未启动 gamemd.exe、无孤儿。

## R449 第 449 轮（2026-12-06）
- 静态主攻 H2：0x7E11D0..0x7E1210 连续 17 个 .text 指针 u32 窗口，三槽目标非函数入口；C11 十二 id 逐项 H1 裁定（5 做过缺凭证、7 从未回跑）；门禁 rc=0，C16 736:1426/sha775fc4c6 一致。主会话复算 A 57/57、B 16/16 PASS；未改 EXE/FACT_INDEX/门禁表。

- C16 重钉734/735/737 sha07be379e，门禁49a5f991f579af32 exit=0/unpinned=0。
## R450（2026-12-06）三调用点第二实参 H2 异源与 C11 阻断假阳性纠偏
- 任务2486（HY4-free 请80/实12轮）判 0x7CF7E8 三调用点第二实参 H2 异源：无共同构造函数（三处 lea ecx,[esp+X]=0），S1 push eax，S2/S3 push [ebp+0xc] 同槽写 @0x7D0F8E；同叶子 0x7CF7BD 返回仅为值等价。
- 任务2487（HY4-free 请80/实31轮）判 0xB78B90/88 双槽 H2：29 条字面引用分属四区间，第三方区间无到 0x7CF7E8/0x7D02BE 的直接 E8 边；寄存器/间接引用不可判。
- 任务2488（HY4-free 请80/实37轮只读）C16 现态 H1；其 C11 阻断 H2 经主会话复算为假阳性，四例 R065 窗口内自述行 verify_recheck_line=True。verify_final.py 28/28 PASS；看板归档 R396/R397 两段；五项 CR OK；未改 EXE/FACT_INDEX/门禁、未启动 gamemd.exe、无孤儿。

- C16 补记：新增 2.738 触发 C16b，显式重钉 738:2073/整表 sha f4e7fe01ab8cef54/门禁 sha f4e7fe01ab8c，exit=0/FAIL=0/unpinned=0。


## R451（2026-12-06）0xB78B90/88 同帧双槽写点 H1 与 C11 十二 id 补写路径复核
- 任务2490（HY4-free 请80/实16轮3.9min）：0x7CFB03 a3908bb700 mov [0xB78B90],eax + 0x7CFB08 8935888bb700 mov [0xB78B88],esi 同基本块连续写入，判 H1；引用21/8、错锚0，0xB78BA4反控选点不当已记录。
- 任务2491（HY4-free 请80/实18轮2.67min）：C11十二id verify_recheck_line 12/12 True、反控5/5 False；主会话复现12/12 True、反控3/3 False。C17a边界：id22/26/27/28路径R84/R81/R88>R065，落盘需>=路径min或重钉C17_PIN；本轮不改门禁。
- 主会话复算 A 字节/写者/反控与 B verifier 全通过；看板先归档 R398/R399 两段；四件套 wx 备份+sha/CR 断言；未改EXE/FACT_INDEX/DISC_RECHECK、未启动gamemd、未整段detail、无孤儿。

- C16 补记（R451）：新增 §2.739 后显式重钉 C16_FLOORS 739:889，整表 sha 78bb59ef0926b96a，门禁 check_disc.py sha 72950201f614233c，rc=0/FAIL=0/unpinned=0。
## R452（2026-12-06）0x7CF7E8 写点派生源纠偏与 0xB78B94/98 写者撤回

- 2493/2494 两 HY4-free 卡回收（请80/实4、7轮，无OVERTIME）：0xB78B88 写点 ESI 为 shr 派生值，R451 入参原值说法纠偏；0xB78B94/98 写者实证，R448 零写者 H2 撤回。主会话复算 20/22 PASS（两差异为统计口径）。
- 四件套 wx 备份+sha/CR 断言；看板先归档最早两段；未改 EXE/FACT_INDEX/DISC_RECHECK、未启动 gamemd.exe、未整段 detail、无孤儿进程。

## R453 (2026-12-06)

- 任务：2496/2497 两张 HY4-free 80 轮卡，9/10 轮，无 OVERTIME。
- 交付：0x7CF7FB 字节更正 2b710c；0xB78B98 两处 A3 写异源裁定 H2；0x7CF7FB 结构字段 H3 静态边界；主会话 14/14 复算 PASS。
- 门禁：CR 1081/137/337/0/2952 OK，看板 256 行；未改 EXE/FACT_INDEX/DISC_RECHECK。
## R454（2026-12-06）三调用点对象同源 H2 与 [ecx+0xC] 只读边界
- 任务2499/2500/2501：三 HY4-free 卡请80/实8/11/15轮，无 OVERTIME；三处 E8 call 真、0x7CF7FB [ecx+0xC] 唯一对象读；审计订正 A2/A3 0x7D0F8E 支配写回同源 0x7CF7BD。
- 主会话 _r454/verify_final.txt 13/13、verify_corrected.txt 7/7 PASS；看板归档 R402/R403 两段后追加本轮；四件套 wx 备份+sha/CR 断言；未改 EXE/FACT_INDEX/DISC_RECHECK，未启动 gamemd.exe，无孤儿。
## R455（2026-12-06）0x204/0x144 地址合成链 H1 与叶子非构造 H2
- 2503/2504 HY4-free（请80/实8轮）+ 2505 deepseek 审计（请65/实8轮）全回收无 OVERTIME；H1 同链、H2 叶子非构造，主会话复算 26/28（口径修正后全 PASS）+ 审计 11/11 PASS。
- 四件套 wx 备份+sha/CR 断言；C16 显式重钉 741/742/743，门禁 rc=0/unpinned=0；五项 CR OK(1081/137/337/0/2952)。未改 EXE/FACT_INDEX/DISC_RECHECK，未启动 gamemd.exe，无孤儿。
## R456（2026-12-06）0x7CF821 二次索引同源闭合与链表语义 H3
- 2507/2508 两 HY4-free 卡（请80/实12/17轮）无 OVERTIME：0x7CF97A/0x7CF986 基址来自 0x7CF821 合成地址，edi=clamp((ebx>>4)-1,0x3f)；目标链 +4/+8 写非严格交叉，H3 静态边界。2509 deepseek 审计请65轮 wait 超时未产出；按免费优先重试 2510（HY4-free 请65/实13轮）无 OVERTIME，判卡A H3 未被反证、卡B H1 主结论未被反证但 +4 双语义需风险注记。
- 主会话规则D复算：EXE sha 73201cc0…；锚 894df0/8b4df0/8d0cf9/891a/ff08 在 VA 均对齐、错锚0；8d0cf9 .text=4，8b4df0=31，ff08=151，891a=35，反控0。四件套 wx 备份+sha/CR 断言；未改 EXE/FACT_INDEX/DISC_RECHECK、未启动 gamemd.exe、未整段 detail、无孤儿。
## R457（2026-12-06）0x7CF998 门控闭合与 C11 补写阻塞
- 2512(Card A HY4-free 请80/实31轮无OVERTIME)：H3；0x7CF99B/0x7CF99E 相等门控 0x7CF9A0/0x7CF9AC 字节计数与四个 dword OR 位图写入，不等分支跳过；直接 E8 调用点 0x7C9406/0x7D0FD8/0x7D101C 三处，拒绝升格运行期链语义。
- 2513(Card B HY4-free 请80/实32轮无OVERTIME)：H2；gap 12 与 frozen 交集空，12/12 最小自述行 tempfile 通过、36/36 反控拒绝；补写触发 C11b/C17/C18 钉漂移，22/26/27/28 因产物路径轮号超 R065 结构性无法避开 C17a。
- 2514(Audit HY4-free 请65/实22轮无OVERTIME)：两卡未被反证；主会话复算 64/64 PASS，C17a SHA d89488c62756629e51a81290550044922f04ef885ecad23b43af4b470b3f6781；看板先归档 R404/R405 两段后追加；五项 CR OK(1081/137/337/0/2952)；未改 EXE/FACT_INDEX/门禁、未启动 gamemd.exe、未整段 detail、无孤儿。

## R458（2026-12-06）0x7CF7E8 调用约定 H1 与 IAT 纠偏
- 2516/2517 HY4-free 80轮卡（实9/19轮）交付栈账本与三调用点证据，2518 HY4-free 65轮审计（实9轮）交付审计；三卡无OVERTIME。
- 主会话复算29/29 PASS；0x7D101C add esp,0x14=3+2 dword cdecl 清栈，callee ret C3；IAT 0x7E1278=HeapAlloc 由导入表实钉，审计反证被否。
- 看板先归档R406/R407两段；四项CR OK；未改EXE/FACT_INDEX/DISC_RECHECK/check_disc.py、未启动gamemd.exe、未整段detail、无孤儿。
## 第 459 轮（2026-12-06）

- 静态主攻：0x7D0A20 函数体真实 E8=0、FF24=8、rep movsd=4、ret 前 mov eax,[ebp+8] → 判 memcpy(dest,src,len)，HeapAlloc 包装 H1 与独立分配 H2 均排除；裸 E8 字节假阳性 0x7D0B27/0x7D0B2B 已标明。
- 两卡：2520 A（HY4-free 请80/实15轮）与 2521 B（请80/实26轮）均成功无 OVERTIME；主会话规则 D 复算 main_recompute_final.txt 通过。
- IAT 0x7E1278 重钉 KERNEL32!HeapAlloc 槽（第106项），call 命中 5 处；否证 R458 审计卡错误结论，保留“槽非 thunk/入口”边界。
- E8 调用点 11 vs 3 口径分歧未消解，不作事实；未改 EXE/FACT_INDEX/DISC_RECHECK/check_disc.py，未动态，无孤儿。
## R17 第 460 轮（2026-12-06）
- 静态主攻：0x7D0A20 直接 E8 调用点 11 处逐点字节锚点自洽，3 处为单一起点对齐解码子集；11 vs 3 分歧闭合。7 处 cdecl 0xC 清栈支持 memcpy 判读，0x7CDE0C/0x7CDDDB 保留边界。
- 两卡：2523 A（HY4-free 请80/实10轮）、2524 B（请80/实8轮）均成功无 OVERTIME；主会话规则 D 复算 _r460/main_recompute2.txt + main_recompute3.txt。
- 写入：四件套 wx 备份+sha/CR 断言；C16 新增 748 floor 显式重钉；未改 EXE/FACT_INDEX/DISC_RECHECK/check_disc.py；未动态，无孤儿。

## R17 第 461 轮（2026-12-06）
- 静态主攻：0x7C9549/0x7C9660 两处 0x7D0A20 调用者判 H2 异构；三 push 源、ebx/[esi] 角色与 [ebp+8] 写回方向相反，不能合并为同一对象游标推进；共同点只说明数据相关。
- 两卡：2526 A（HY4-free 请80/实11轮）、2527 B（HY4-free 请80/实6轮）无 OVERTIME；规则 D 复算 _r461/main_recompute.txt；错锚口径分别记录。
- 写入四件套 wx 备份+sha/CR 断言；未改 EXE/FACT_INDEX/DISC_RECHECK/check_disc.py；未动态，无孤儿。
## R17 第 462 轮（2026-12-06）
- 静态主攻：0x7CC8DA/0x7CE014 判 H2 异构，R461 游标签名两处全缺；三 push 源与写回各不相同，不能合并为同一对象游标推进。主会话规则 D 复算 _r462/main_recompute.txt。
- 两卡：2529 A（HY4-free 请80/实12轮）、2530 B（请80/实3轮）无 OVERTIME；0x7D5EDC 边界回溯假阴性已订正，11 处集合不变。
- 写入四件套 wx 备份+sha/CR 断言；C16 新增 750 floor 显式重钉；未改 EXE/FACT_INDEX/DISC_RECHECK/check_disc.py；未动态，无孤儿。
## R17 第 463 轮（2026-12-06）
- 静态主攻：0x7D0FCF/0x7D1013 双调用合并清栈判 H2 同一形态（三 push eax,ebx,edi，第二 call 0x7CF7E8，add esp,0x14，R461 写回全缺）；0x7CE02C 与 0x7CE014 同型兄弟；0x7CDDDB/0x7CDE0C 另型。主会话规则 D 复算 _r463/main_recompute.txt。
- 新静态事实：0x7CDE2B call [esi+0x87C488] 为 vt==[esi] 独立实例，字节 ff9688c48700 全镜像唯一命中 1。
- 两卡：2532 A（HY4-free 请80/权威8轮）、2533 B（请80/权威13轮）无 OVERTIME；卡面自报 4/6 轮与权威值差异已记录。
- 写入四件套 wx 备份+sha/CR 断言；C16 新增 751 floor 显式重钉；未改 EXE/FACT_INDEX/DISC_RECHECK/check_disc.py；未动态，无孤儿。
## R17 第 464 轮（2026-12-06）
- 静态主攻：订正 R463 对 0x7cde2b call [esi+0x87c488] 的 vt==[esi] 判读，主会话复算确认 esi=栈参*12、0x87c484/0x87c488 为步长12全局数组元素相邻字段，判 H2；运行期槽目标静态不可判定。
- 两卡：2535 A（HY4-free 请80/权威10轮）、2536 B（请80/权威20轮，[OVERTIME 10.55分>8分预算]）；A/B 产物 _r464/。
- 门禁次优先：C11 十二 claims-none id A=12/B=0/C=0，5 条带 R129 障碍；check_disc.py exit=0，R137 五 FAIL 描述过期；未改门禁判据。
- 看板先归档 R410/R411 两段后追加本轮；四件套 wx 备份+sha/CR 断言；C16 显式重钉；未改 EXE/FACT_INDEX/DISC_RECHECK；未动态，无孤儿。

## R17 第 465 轮（2026-12-06）
- 静态主攻：0x87c484 步长12全局数组跨函数拓扑闭合，+4 间接调用唯一、+0 跨函数读写、0x7cdb14→0x7cdd5a 三处调用反向零；仅结构可定。主会话复算 _r465/main_recompute.txt。
- 两卡：2538 A（HY4-free 请80/权威7轮）、2539 B（请80/权威23轮）无 OVERTIME；规则 D 复算 26/26 PASS。
- 门禁：C11 七条纯免检 id 正控/反控各 7/7，单列补凭证不足（C18_VACUOUS 隐藏依赖）；C20 仅 normpath、C7 三活分支钉零；门禁 rc=0，未改判据。
- 写入四件套 wx 备份+sha/CR 断言；看板先归档 R412/R413 两段后追加本轮；未改 EXE/FACT_INDEX/DISC_RECHECK/check_disc.py；未动态，无孤儿。

## R17 第 466 轮（2026-12-06）
- 静态：0x7D48B1/0x7D5EDC H2 异型，0x7D0A20 调用点 11 处逐点闭合；主会话复算 23/23。
- 门禁：C11 五 R129 障碍未解除，C20 normpath-only，C7 三零形状为活项无数据；gate rc=0。
- 写入：看板先归档 R414/R415 两段再追加；四件套 wx 备份+sha/CR 断言；未改 EXE/FACT_INDEX/DISC_RECHECK/门禁判据；无孤儿。

## R17 第 467 轮（2026-12-06）
- 静态：0x7E1278 五个 HeapAlloc IAT 调用点 H2 异型，裸锚 5 处、写回四域互斥；仅 0x7D0FFA 喂 memcpy。主会话复算 34/34。
- 门禁治理：C16 自动派生/批量重钉/现状三方案只读对照，维持现状；gate rc=0/FAIL=0；未改判据。
- 两卡 2544/2545 HY4-free 请80/权威18、11轮无 OVERTIME；四件套 wx 备份+sha/CR 断言；未动态、无孤儿。


## R17 第 468 轮（2026-12-07）
- 静态：0x7E1294 VirtualAlloc 两调用点 H2 异型闭合，裸锚 2 处、错锚/反控全 0、函数边界明确；运行期参数静态不可判定。主会话复算 28/28。
- 门禁治理：C11 五 R129 障碍 id 只读复核 V2（可自然落地、判据活性在），隐藏依赖不遮蔽；gate rc=0/fail=0；未改判据。
- 两卡 2547/2548 HY4-free 请80/权威7、24轮无 OVERTIME；四件套 wx 备份+sha/CR 断言；未动态、无孤儿。
## R17 第 469 轮（2026-12-07）
- 静态主攻：0x7E1298 HeapCreate 唯一调用点 0x7CF6C2 判 H1；裸锚 1、写回 0xB78B9C，运行期参数不可判定；主会话复算 34/34 PASS。
- 门禁次优先：C16 757 节最小重钉 V1；C16_UNPINNED_MAX=2，单节未钉不 FAIL；反控/正控均 rc=0/FAIL=0。
- 任务 2550/2551 HY4-free 请80/权威14、23轮，无 OVERTIME；四件套 wx 备份+sha/CR 断言；未改 EXE/门禁判据、未动态、无孤儿。

## R17 第 470 轮（2026-12-07）
- 静态主攻：0x7E127C HeapFree 裸锚 4 处，hHeap 全局 [0xB78B9C]，pMem 三处对象字段一处 esi；E8 交叉引用 0；判 H2 分散多消费者形状。
- 任务 2553 HY4-free 请80/权威28轮，无 OVERTIME；主会话复算通过，门禁 rc=0/FAIL=0/unpinned=0；新增 758 节未改门禁常量。
- 四件套 wx 备份+sha/CR 断言；未改 EXE/门禁判据、未动态、无孤儿。
## R17 第 470 轮（2026-12-07）
- 静态主攻：0x7E127C HeapFree 裸锚 4 处，hHeap 全局 [0xB78B9C]，pMem 三处对象字段一处 esi；E8 交叉引用 0；判 H2 分散多消费者形状。
- 任务 2553 HY4-free 请80/权威28轮，无 OVERTIME；主会话复算通过，门禁 rc=0/FAIL=0/unpinned=0；新增 758 节未改门禁常量。
- 四件套 wx 备份+sha/CR 断言；未改 EXE/门禁判据、未动态、无孤儿。

## R17 第 470 轮（2026-12-07）
- 静态主攻：0x7E127C HeapFree 裸锚 4 处，hHeap 全局 [0xB78B9C]，pMem 三处对象字段一处 esi；E8 交叉引用 0；判 H2 分散多消费者形状。
- 任务 2553 HY4-free 请80/权威28轮，无 OVERTIME；主会话复算通过，门禁 rc=0/FAIL=0/unpinned=0；新增 758 节未改门禁常量。
- 四件套 wx 备份+sha/CR 断言；未改 EXE/门禁判据、未动态、无孤儿。

## R17 第 471 轮（2026-12-07）
- 静态主攻：0x7E12A4 HeapReAlloc 裸锚 2 处，0x7CFE44 EAX→全局 [0xB78B98]、0x7D104D EAX→EDI，判 H2；E8 交叉引用 0。
- 门禁次优先：C11 十二 claims-none id 现态零 FAIL，R128/R129 正反控 12/12 可真 FAIL，R137 五 FAIL 过期；未改门禁常量。
- 任务 2555/2556 HY4-free 请80/权威16/40轮，无 OVERTIME；主会话规则 D 复算；四件套 wx 备份+sha/CR 断言；未动态、无孤儿。

## R17 第 472 轮（2026-12-07）
- 静态主攻：HeapSize 0x7E12A0 唯一调用 0x7D10B6/EAX→ESI；IsBadWritePtr 0x7E129C 四调用与五处谓词测试；全局域和写回域不相交，判 H2。
- 台账次优先：V560 规则 0 命中，CSV 标准转义正反控成立；coverage.tsv/function_atlas.tsv 0 命中，F23/F35/86.19% 维持冻结。
- 任务 2558/2559 HY4-free 请80轮；主会话规则 D 复算与四件套 wx 备份/CR 断言；未改判据、未动态、无孤儿。
- C16 R472 重钉：2.760 节入 C16_FLOORS，门禁 rc=0/FAIL=0/unpinned=2。

## R17 第 473 轮（2026-12-07）
- 静态主攻：VirtualAlloc 0x7E1294 裸锚两处分属相邻函数、EAX 仅 test 判 H2；VirtualFree 0x7E1290 裸锚唯一，写回 [0xB78B90] 堆管理器全局，判 H2 局部/H3 运行期。
- 门禁次优先：C7 三死分支仍零数据行，C11 十二 claims-none id 零 FAIL，R137 五 FAIL 过期；未改判据。
- 任务 2561/2562 HY4-free 请80轮、权威 37/24 轮（2561 OVERTIME 注记）；主会话规则 D 复算 21/21 PASS；看板先归档 R422-R424 三段（263→249 行）后追加。
- C16 R473 重钉 761:900 与 sha 0b620286；四件套 wx 备份+sha/CR 断言；未改 EXE/FACT_INDEX、未动态、无孤儿。

## R474 · 2026-12-07
- 2564/2565 两张 HY4-free 执行卡：HeapDestroy 槽 0x7E1190 裸锚两处判 H2，VirtualProtect 槽 0x7E10D0 裸锚零命中判 H3；主会话规则 D 复算 30/30 PASS。门禁 rc=0/硬 FAIL=0/unpinned=0，C7/C11 现态只读复核，未改判据。四件套 CR 保持 1081/337/137/0。

## R475 · 2026-12-07
- 2567/2568 两张 HY4-free 执行卡：VirtualQuery 0x7E1134 裸锚唯一命中 0x4CB4E5，单函数路径 H1；主会话算术误写 0xBE 被两卡证伪，规则 D 复算 58/58 PASS。历史 0x7E 锚点 10/10 真 IAT call，0xBE 0/6。未改 EXE/FACT_INDEX/判据；未动态、无孤儿。
## R476 · 2026-12-07
- 2570/2571 两张 HY4-free 执行卡：GetLastError 槽 0x7E1200 裸锚 71 处全真实 IAT call、多函数/EAX 消费域不相交判 H2；SetLastError 槽 0x7E12B4 唯一命中 0x7D1467 判 H3。主会话复算 46/46 PASS。
- 看板先归档最早 R425/R426 两段（261→249 行）后追加本轮；四件套 wx 备份+sha/CR 断言；C16 显式重钉 2.764 节；未改 EXE/FACT_INDEX/判据、未动态、无孤儿。
## R477 · 2026-12-07
- 2573/2574 两张 HY4-free 执行卡：GetTickCount 槽 0x7E1138 裸锚 7 处、ff15 真实调用 5 处（0x52FDEE/0x60A9D2/0x615799/0x615C67/0x7958B5），EAX 首消费域互异判 H2；反控全 0、HeapFree 正控 4。主会话复算 FINDINGS.md。
- 卡 B 发现线性 lite 在 0x46F5A0 因 HLT 提前终止；函数入口级 E8 计数仍缺稳定证据，不预估。看板 252 行未达归档线；四件套 wx 备份+sha/CR 断言；C16 显式重钉 2.765 节；未改 EXE/FACT_INDEX/判据、未动态、无孤儿。
## R478 · 2026-12-07
- 2576/2577 两张 HY4-free 执行卡：WaitForMultipleObjects 0x7E113C 裸锚 3 处（0x664639/0x787E21/0x787F23）均 WAIT_TIMEOUT 消费判 H2；GetCurrentThreadId 0x7E11D0 裸锚 5 处、0xB730E8 单写单读字面量配对判 H2；反控全 0。主会话复算 44/44 PASS，FINDINGS.md。
- 卡 A 纠正 bWaitAll/dwMilliseconds 提示，0x12 实测为 nCount；0x787E21/0x787F23 入口级 E8 入站仍缺稳定证据。看板 255 行未达归档线；四件套 wx 备份+sha/CR 断言；C16 显式重钉 2.766 节；未改 EXE/FACT_INDEX/判据、未动态、无孤儿。
## R479 · 2026-12-07
- 2579/2580 两张 HY4-free 执行卡：GetLastError 0x7E1200 裸锚 71 处（14 处错误码比较），GetProcAddress 0x7E1250 裸锚 4 处（2 处 call eax 动态解析），WaitForSingleObject 0x7E11DC 裸锚 20 处，GetCurrentProcessId 0x7E12E8 两处 ff25 尾调 0x7D5719/0x7DCF22；四槽判 H2，入口级与运行期身份仍缺稳定证据。
- 2580 权威标记 OVERTIME（38 轮/11.65 分 vs 预算 8 分）；主会话规则 D 复算 68/68 PASS。看板 258 行未达归档线；四件套 wx 备份+sha/CR 断言；C16 显式重钉 2.767 节；未改 EXE/FACT_INDEX/判据、未动态、无孤儿。
## R479 · 2026-12-07
- 2579/2580 两张 HY4-free 执行卡：GetLastError 0x7E1200 裸锚 71 处（14 处错误码比较），GetProcAddress 0x7E1250 裸锚 4 处（2 处 call eax 动态解析），WaitForSingleObject 0x7E11DC 裸锚 20 处，GetCurrentProcessId 0x7E12E8 两处 ff25 尾调 0x7D5719/0x7DCF22；四槽判 H2，入口级与运行期身份仍缺稳定证据。
- 2580 权威标记 OVERTIME（38 轮/11.65 分 vs 预算 8 分）；主会话规则 D 复算 68/68 PASS。看板 258 行未达归档线；四件套 wx 备份+sha/CR 断言；C16 显式重钉 2.767 节；未改 EXE/FACT_INDEX/判据、未动态、无孤儿。
## R480 · 2026-12-07
- 2582/2584 两张 HY4-free 执行卡（2582 OVERTIME 29 轮，2584 15 轮）交付 cardA/cardB；2583 首次失败 error_max_turns。SetLastError 0x7E12B4 唯一真实 call@0x7D1467；GetModuleHandleA 0x7E1240 三处、LoadLibraryA 0x7E1220 三处、GetModuleFileNameA 0x7E11A8 七处真实 call，均 H2；LoadLibraryA@0x4AECD8 与 GetProcAddress@0x4AECEA 同一动态解析链。
- 修正 R479 卡面 0x48ECEA 笔误（正确 0x4AECEA）；主会话规则 D 复算 140/140 PASS。四件套 wx 备份+sha/CR 断言；C16 显式重钉 2.768 节并重钉 sha；未改 EXE/FACT_INDEX/判据、未动态、无孤儿。
## R481 · 2026-12-07
- 2586/2587 两张 HY4-free 执行卡交付 cardA/cardB：2586 23 轮/5.63 分无 OVERTIME；2587 43 轮/13.28 分权威 OVERTIME。cardA PEB_LDR_DATA 判 H4（FS:[0x30]/[0x18] 四种编码 0 命中，H2 闭合 0）；cardB RTTI 判 H3（合法 RTTI 虚表 0，R91 型三站点 0x4d1010/0x6ba83b/0x6ba870）。
- 主会话规则 D 复算 48/48 PASS（含 R91 三站点单地址 detail）。四件套 wx 备份+sha/CR 断言；C16 显式重钉 2.769 节；未改 EXE/FACT_INDEX/判据、未动态、无孤儿。
- R482　2589/2590 两张 HY4-free 执行卡各申请 80 轮，均 succeeded 无 OVERTIME（21轮/6.55分、32轮/5.77分）。R91 三站点逐站点取证：cardA 前后指令+初始化/消费域+E8 入站，cardB 间接 call 18523/disp 0x8=1310/严格 RTTI 关联 0/指针候选 4528+358。主会话规则 D 复算 _r482/main_recompute.py 48/48 PASS，裁定手写间接函数指针表模式，非编译器 RTTI 虚表；运行期对象身份留 win-main。四件套 wx 备份+sha/CR 断言写入；未改 EXE/FACT_INDEX/判据、未动 gamemd.exe、无孤儿。
## R483 · 2026-12-07
- 2592/2593 两张 HY4-free 执行卡各申请 80 轮：2592 succeeded 13轮/6.80分、2593 succeeded 20轮/4.55分，均无 OVERTIME。S1 四 .rdata 锚点逐字节取证：首 dword 均落 .text，LE 交叉引用各 8 次，仅 0x7e8b38(25项)/0x7e8b1c(6项) 为函数表基址，另两址后随数据指针；cardB 声称 RTTI vtable 但严格 COL=0 自相矛盾。
- 主会话规则 D 复算 _r483/main_recompute.py 15/15 PASS：全局严格 TypeDescriptor/COL 均 0，裁定为间接函数指针表对象，非 RTTI 虚表；运行期对象身份留 win-main。四件套 wx 备份+sha/CR 断言；未改 EXE/FACT_INDEX/判据、未动 gamemd.exe、无孤儿。
## R484（2026-12-07）
- 2595/2596 两张免费 HY4 执行卡各申请 80 轮，15 轮与 17 轮交付；主会话复算 18/18 PASS。
- 8 个唯一四槽初始化站点 + 3 项 COM thunk + COL 零引用；落 _r484/FINDINGS.md；未改 EXE/FACT_INDEX/门禁，无孤儿。
## R485 · 2026-12-07
- 2598/2599/2600 三张 HY4-free 执行卡各申请 80 轮，73/27/39 轮交付，均有 OVERTIME 标注；主会话复算 _r485/main_recompute.py 52/52 PASS。
- 8 个四槽初始化站点分属 8 函数边界判共享接口布局兄弟类构造函数；+0/+4 为函数表、+8/+12 数据指针同基址消费者 0；C11 现态零 FAIL，R137 五 FAIL 过期。归档 2 段后看板 249 行，未改判据/EXE，无孤儿。
## R486 · 2026-12-07
- 2602/2603 两张 HY4-free 执行卡各申请 80 轮，72/40 轮交付且均 OVERTIME；主会话复算 _r486/main_recompute.py 65/65 PASS。
- 25+6 方法体逐项解码，三项 COM IUnknown 式 thunk；0x4d266e call [edx+0x60] 落 0x7e8b38 槽 24 的 0x4d28d0，EDI 为入口带入对象指针。归档 2 段后看板 242 行，未改判据/EXE，无孤儿。

## R487（2026-12-07）· slot24 叶子 helper 与跨接口相邻槽
- 2605 HY4-free 30轮/5.85min（无 OVERTIME）、2606 HY4-free 22轮/9.97min（OVERTIME）；均 succeeded，卡内申请 80 轮。
- 0x4d28d0 只读 +0x34/+0x38 并写栈参指针；直接 E8 0，唯一静态引用是 0x7e8b38 slot 24；call [reg+0x60] 211 处含 0x4d266e。
- 两表写入同一对象相邻槽，21 个双常量窗口全在安装器序列；slot-copy 不跨表复制，运行期指针别名未判。
- 主会话规则 D 复算 48/48 PASS；看板 245 行无需归档；未改 EXE/FACT_INDEX/判据，未启动 gamemd.exe，无整段 detail，无孤儿。
## 第 488 轮（2026-12-07）· 0x7e8b1c 槽体分类与 disp 0x60 全覆盖
- 2608/2609 HY4-free 均 succeeded，分别 17 轮/2.6 分与 40 轮/7.4 分，均无 OVERTIME；卡内申请 80 轮。
- 0x7e8b1c 25 槽分类：thunk 3 / reset 4 / real method 7 / const stub 8 / unknown 2 / out-of-text 1。
- 全 .text skipdata 全覆盖：disp 0x60 共 234 处，0/234 前 16 指令直接链接两表常量；R487 的 211 为漏扫无效字节，本轮纠错。
- 主会话复算 26/26 PASS；看板 251+4=255 行无需归档；未改 EXE/FACT_INDEX/判据，未启动 gamemd.exe，无整段 detail，无孤儿。

## 第 489 轮（2026-12-07）· 安装器同基址相邻写入与 disp60 调用字段来源
- 卡片：2611 A / 2612 B，HY4-free 各申请80轮，实 15/32 轮，均 succeeded 无 OVERTIME。
- 产物：_r489/cardA、cardB 的 forensic.py/evidence.json/summary.md；主会话 _r489/main_recompute.py 29/29 PASS。
- 关键结果：8 物理安装器站点将 0x7e8b38/0x7e8b1c 写入同基址相邻 disp 0/4；233/234 call [reg+0x60] 有 [base+0/4] 定义；0/234 字面 64 字节 locality 含表常量；slot-copy 不跨表。
- 收口：未改 EXE/FACT_INDEX/判据，未启动 gamemd.exe，无整段 detail，无孤儿。
## 第 490 轮（2026-12-07）· 安装器第二写者排除与 32 槽字节实证
- 卡片：2614 A / 2615 B，HY4-free 各申请80轮，实 30轮/15.13min 与 44轮/9.37min，均 succeeded 但有 OVERTIME；产物 _r490/cardA/cardB 的 forensic.py/evidence.json/summary.md。
- 主会话 _r490/main_recompute.py 30/30 PASS：全文件 dword 扫描 8+8 处，逐址反汇编确认 8 个物理安装器把 0x7e8b38/0x7e8b1c 写入 esi/edi 的 disp0/4，第二写者 0；0x7e8b38 32 槽 31 在 .text、1 出界 0x8007d0，与 0x7e8b1c 共享 18 目标且逐位置相等 0；0x887680/84/88 各 2 命中，0x4104c0 读三全局写本对象 +0/+4/+8，未见跨表消费者。
- 分类标签（const-stub/method/reset/thunk）为启发式，主会话独立解码得 20/5/6/1+1 与卡片 16/10/4/1+1 不一致，不作硬事实；客观字节、首个 ret、共享目标与全局引用均复算一致。
- 看板归档 R433/R434 两段后 254 行追加本段 259 行；未改 EXE/FACT_INDEX/判据，未启动 gamemd.exe，无整段 detail，无孤儿。
## 第 491 轮（2026-12-07）· 安装器函数边界证伪与 0x8007d0/全局链实证
- 卡片 2617 A / 2618 B，HY4-free 各申请80轮；2617 实 61轮/9.4min 报 error_max_turns 但产物完整（12/12 自检），2618 实 9轮/2.67min succeeded；产物 _r491/cardA/cardB 三件套。
- 主会话 _r491/main_recompute.py 39/39 PASS：8 个安装器 disp0/disp4 相邻写复算一致；卡片 8 构造函数体结论未独立确认，最近 ret 边界仅得 4 个共享/未解入口区，5 处 ecx 来源、3 处未解。
- 0x8007d0 属 .rdata（0x40000040 不可执行）且为 0x7e8b38 表 slot25，slot29 实测 0x4d2930，非直接代码指针；0x887680/84/88 由 0x410110 单 xor eax,eax 块零写，0x4104c0 读后写对象 +0/+4/+8，与两表无静态汇聚。
- 未改 EXE/FACT_INDEX/判据，未启动 gamemd.exe，全段 lite 扫描 1162057 指令/64KB 分块，无整段 detail，无孤儿。
