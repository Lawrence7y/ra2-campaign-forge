## R416（2026-12-06）atexit 退场调用链分离与独立第二虚表 0x7e16b0 静态定论
- 任务2370(Card A HY4-free 请80/实际10轮，2.58min 无OVERTIME)：消费者函数入口0x7cbe1c有4个直接调用者，与注册函数0x7c970c唯一调用者0x7c978e零交集，0x7c970c不直接转入循环。
- 任务2371(Card B HY4-free 请80/实际16轮，3.58min 无OVERTIME)：0x7e16b0为独立完整虚表(17槽/终止0/6处c706写回)，首槽0x4019a0同一构造子依次写0x7e16b0与0x7e1668到同一[esi]；216候选/768写回聚合一致，strict计数94/92不自洽故不采信92/86为精确值。
- 主会话_r416/lead/recompute.py 65/65 PASS；看板254行无需归档；五项CR OK(1081/137/337/0/2952)；未启动gamemd.exe、未整段detail、未改门禁/FACT_INDEX、无孤儿进程。
## R417（2026-12-06）双 vptr 覆盖写裁定与 C16 门禁现态复算
- 任务2373(Card A HY4-free 请80/实际16轮，3.13min 无OVERTIME)：0x4019a0同一[esi]先写0x7e16b0后写0x7e1668为覆盖写，最终vptr=0x7e1668；A/B写回6/7处，0x7cbe1c与两vptr无直接静态引用。
- 任务2374(Card B HY4-free 请80/实际18轮，9.15min 有OVERTIME)：C16表sha自洽但348/350旧值高2字节，gate现态2 FAIL(C16 hollow、C16b unpinned 287>2)；277节floor来源在R14正文可机械取得，本卡只读未改门禁。
- 主会话_r417/lead/recompute.py 46/46 PASS；五项CR OK(1081/137/337/0/2952)；未改check_disc.py/FACT_INDEX、未启动gamemd.exe、未整段detail、无孤儿进程。

## R418（2026-12-06）C11 现态裁定与两虚表语义分离边界
- 任务2376(Card A HY4-free 请80/实际16轮，4.33min 无OVERTIME)：12 个 landable id 全为 claims-none/unverifiable，C11/C17/C18 结构性 0；R137「5 FAIL」过期，gate 现态 2 FAIL 仅 C16/C16b。
- 任务2377(Card B HY4-free 请80/实际5轮，5.50min 无OVERTIME)：0x7e16b0/0x7e1668 各 17 槽、共享 3 槽，写回 6/7 处地址无交集；H2 否证、H1 未证，落 H3。
- 主会话 _r418/lead/recompute.py 34/34 PASS；看板先归档最早 R369/R370 两段再追加本轮；五项 CR OK(1081/137/337/0/2952)；未改门禁/FACT_INDEX、未启动 gamemd.exe、未整段 detail、无孤儿进程。

## R419（2026-12-06）两虚表写回模板上层链收窄与 V658 回退复核
- 任务2379(Card A HY4-free 请80/实际27轮，7.23min 无OVERTIME)：十处 c706 写回点 esi<-ecx；三个 A 组入口首条 call 转入 0x47aa30；0x535a70/0x759510 同一 [esi] 先 0x7e16b0 后 0x7e1668；H1 削弱，H2 获支持但生命周期未闭合。
- 任务2380(Card B HY4-free 请80/实际1轮，15.12min 有OVERTIME)：V658 仅 F01 R294 追加，D7/逐 fid/底数 0 命中；指针仍 V657，gate C19/C20 ok，2 FAIL 仅 C16/C16b；维持 V657 禁止凭目录存在升版。
- 主会话 _r419/lead/recompute.py 98/98 PASS；看板先归档最早 R371/R372 两段再追加本轮；五项 CR OK(1081/137/337/0/2952)；未改门禁/FACT_INDEX、未启动 gamemd.exe、未整段 detail、无孤儿进程。

## R420（2026-12-06）0x47aa30 对象传播与 C16_FLOORS 全量重钉
- 任务2382(Card A HY4-free 请80/实际9轮，1.35min 无OVERTIME)：0x47aa30 写新表后 eax=esi 返回同一 this；13 个调用者无同一函数内先写旧表；三条 +0x14 旧→新覆盖链；H1 无支持、H2 未闭合、H3 保留。
- 任务2383(Card B HY4-free 请80/实际19轮，3.97min 无OVERTIME)：C16_FLOORS 重钉 693 项，348=13706/350=12664/474=1301，sha bfac7c28..17b97cd；模拟门禁 0 FAIL，C19/C20 ok。
- 主会话 _r420/lead/recompute.py 57/57 PASS；看板先归档最早 R371/R372 两段后追加本轮；重钉 check_disc.py 至 83008 字节；五项 CR OK(1081/137/337/0/2952)；未改 FACT_INDEX、未启动 gamemd.exe、未整段 detail、无孤儿进程。

## R421（2026-12-06）0x47aa30 返回值未传播与门禁业务现态
- 任务2385(Card A HY4-free 请80/实际17轮，5.62min 无OVERTIME)：13 调用点 call 前旧/新表写 0/0，call 后 eax 严格使用 0/13；间接 call this 非返回值。H1 不支持、H2 未闭合、H3 保留。
- 任务2386(Card B HY4-free 请80/实际12轮，2.57min 无OVERTIME)：门禁 exit=0/FAIL=0；C7 三死分支 0 行，C11 ok=0/fail=0/frozen=12/claims-none=19，R137 5 FAIL 过期；C20 指针一致 V657。
- 主会话 _r421/lead/recompute.py 68/68 PASS；四件套 wx 备份+sha/CR 断言一次性写入；未改 EXE/门禁/FACT_INDEX、未启动 gamemd.exe、未整段 detail、无孤儿进程。

## R422（2026-12-06）0x47aa30 前提否证与 C11/C7 自然行判据
- 任务2388(Card A HY4-free 请80/实际4轮，2.13min 无OVERTIME)：0x47aa30 唯一 call 0x431b20，写新表后无 [esi] 读；0x43adxx 普通字段初始化，0x47af10 两组 vptr 读+间接调用无静态链接回。H1 部分否证、H2 内部闭合不支持、H3 保留。
- 任务2389(Card B HY4-free 请80/实际10轮，1.62min 无OVERTIME)：门禁 exit=0/FAIL=0 结构性零；C11 十二 id 全有 R1 自然行（7 完整、5 产物级缺），C7 三分支 NOT_FOUND；R137 5 FAIL 过期。仅设计判据，未改表。
- 主会话 _r422/lead/recompute.py 61/61 PASS；看板归档 R373/R374 后追加；EXE/FACT_INDEX 未改，门禁 check_disc.py 按 C16b 重钉 2.710 后 exit=0/FAIL=0，未启动 gamemd.exe、未整段 detail、无孤儿进程。
## R423（2026-12-06）0x431b20 内部闭合否证与 0x47af10 栈对象传播收窄
- 任务2391(Card A HY4-free 请80/实际12轮，1.92min 无OVERTIME)：0x431b20 30 条指令/0x5f 字节，24 写入 0 读取 0 call，0x431b78 旧值 0x7e3a2c 后被 0x47aa3c 新表 0x7e1668 覆盖；全 .text 仅 3 个 E8 调用点，H2 内部闭合排除、H3 保留。
- 任务2392(Card B HY4-free 请80/实际10轮，3.82min 无OVERTIME)：0x47af10 21 个调用点 ecx 全 stack slot、mov ecx,eax 0/21；11 点共现 0x47aa30、8 点同槽、4 点跨 stdcall 不确定、9 点无 ctor；独立构造 0x47a9d0 写同 vptr。
- 任务2393(Card C HY4-free 请80/实际20轮，4.02min 无OVERTIME)：门禁 exit=0/FAIL=0；floors 695 项 sha e1915a588b855289..，节数 698/钉 695/未钉 2；写入 2.710 后 C16b 3>2 触发 FAIL，按纪律重钉 2.710 后 exit=0/FAIL=0；C16d/C19/C20 ok→V657；C11 0/0/12/19、C7 NOT_FOUND 结构性零，R137 5 FAIL 与 R420 拟议 693 均过期。
- 主会话 _r423/lead/recompute.py 66/66 PASS；四件套 wx 备份+sha/CR 断言一次性写入；看板 255→260 行；EXE/FACT_INDEX 未改，门禁 check_disc.py 按 C16b 重钉 2.710 后 exit=0/FAIL=0，未启动 gamemd.exe、未整段 detail、无孤儿进程。
## R424（2026-12-06）独立构造同槽否证与 C16 四节重钉
- 任务2395(Card A HY4-free 请80/实际17轮，3.85min 无OVERTIME)：0x47a9d0 12 条指令/ret 4，写 0x7e1668 后 call 0x47ae10、eax=esi 返回；21 个 0x47af10 点中 7 个窗口候选经绝对栈槽配平 7/7 不同，同槽实例 0。
- 任务2396(Card B HY4-free 请80/实际18轮，2.97min 无OVERTIME)：0x431b20 26 写/26 桶/0 读/0 call，三调用点窗口仅写 0x7e1668；全 .text 7 个新表写、6 个旧表写，错锚全 0。
- 任务2397(Card C HY4-free 请80/实际14轮，4.23min 无OVERTIME)：门禁基线 exit=0/FAIL=0；C16 新增 708=1402/709=2019/710=2061/711=1798 共 698 项，sha a85b6101a3a1cf4f..；写入后 exit=0/FAIL=0、C16d OK/unpinned 0、C19/C20 ok。
- 主会话 _r424/lead/recompute.py 48/48 PASS；四件套字节级备份+sha/CR 断言写入；看板先归档 R375/R376 两段；EXE/FACT_INDEX 未改、未启动 gamemd.exe、未整段 detail、无孤儿进程。
## R425（2026-12-06）返回值传播否证与 C16 末节陷阱重钉
- 任务2399(Card A HY4-free 请80/实际9轮，2.90min 无OVERTIME)：0x47a9d0 12 条指令写 [esi]=0x7e1668 后 call 0x47ae10、eax=esi 返回；13 个调用点 call 后 12 xor ebx,ebx + 1 push ebx，0/13 返回值进入 ecx 或栈槽；21 个 0x47af10 点 14 无窗口候选、7 有但 eax_dest=none，H1 否证。
- 任务2400(Card B HY4-free 请80/实际10轮，3.28min 无OVERTIME)：0x47ae10 7 个 E8 点、82 条指令至 0x47aeed ret，三常量写 0；0x47af10 内 vptr 读+间接 call 在 0x47af2a/0x47af42，0x7e1668 表项 #2/#8 分别 0x47ae10/0x47af10，仅数据等价，H3 保留。
- 任务2401(Card C HY4-free 请80/实际19轮，5.08min 无OVERTIME)：C16 floor711 1798→1797、712=900、699 项 sha ceca86cb6e88e4d4..；naive 只加 712 触发 hollowed FAIL，修正后预演 exit=0/FAIL=0/C16d OK/C19/C20 ok。
- 主会话 _r425/lead/recompute.py 42/42 PASS；四件套 wx 备份+sha/CR 断言一次写入；看板 253 行未达归档线；改 check_disc.py 两处 floor/sha，GATE_VER R166 不变；未改 EXE/FACT_INDEX、未启动 gamemd.exe、未整段 detail、无孤儿进程。

## R426（2026-12-06）0x7e1668 表项重证与 C16 末节重钉
- 任务2403(Card C HY4-free 请80/实际39轮，5.07min 无OVERTIME)：20 dword 中 .text=19/.rdata=1；字节口径 13/20 E8 目标命中、108 站点确认，线性口径 0 命中为假阴性。
- 任务2404(Card A HY4-free 请80/实际37轮，4.98min 无OVERTIME)：13 点返回值切片 mov ecx,eax=0/mov [esp+X],eax=0/push eax=21 且均重写，AF10 消费 0；H1=0/H2=5/H3=8。
- 任务2405(Card B HY4-free 请80/实际25轮，3.55min 无OVERTIME)：7x21 交叉 S=0/C=0/A=4/点=143，字段交集空；H1 未支持、H2 部分保留、H3 保留。
- 主会话复算 26/26 PASS；C16 floor712=899/floor713=新节字节数并重钉 sha；四项写入 wx 备份+sha/CR 断言；门禁 exit=0/FAIL=0/C16d OK/C19/C20 ok；看板行数未达归档线。

## R427（2026-12-06）0x47ae10 尾段间接调用与跨块 H3 保留
- 任务2407(Card A HY4-free 请80/实际16轮，2.98min 无OVERTIME)：0x47ae10 82 指令至 ret 4，0x47aedc/0x47aee0 唯一 edx 间接调用、ebx=ecx 无静态锚点；H1 未支持、H2/H3 保留。
- 任务2408(Card B HY4-free 请80/实际28轮，4.82min 无OVERTIME)：13 点 0x300 切片 H1=0/H2=5/H3=8，R426 八个 H3 全保留，首次不可判 jcc 已列。
- 任务2409(Card C HY4-free 请80/实际16轮，1.80min 无OVERTIME)：+0x40=0x65ca70 不在 E8 集合、+8=0x47ae10 在集合，[esi] 基址不可解析，同表共现 H1 未支持。
- 主会话 20/20+13/13+28/28 PASS；看板先归档 R377/R378 两段；C16 floor713=1834/floor714=新节字节数重钉 sha；门禁 exit=0/FAIL=0/C16d OK/C19/C20 ok。

## R428（2026-12-06）13 点 this 溯源、H3 收敛与 0x65ca70 引用口径
- 任务2411(Card A HY4-free 请80/实际14轮，3.68min 无OVERTIME)：13 个 0x47a9d0 点 ecx 回溯 13/13 无表锚点，H1=0/H2=13/H3=0。
- 任务2412(Card B HY4-free 请80/实际1轮，3.87min 无OVERTIME)：8 个 H3 jcc 双目标展开，3 点共同汇合且 eax 末写相同，5 点无汇合保留 H3。
- 任务2413(Card C HY4-free 请80/实际13轮，2.18min 无OVERTIME)：0x65ca70 E8 命中 0、LE4 命中 3 全 .rdata；0x47ae10 E8 命中 7、LE4 命中 1。
- 主会话 28/28+45/45 PASS；C16 floor714=1889/floor715=新节字节数重钉 sha；门禁 exit=0/FAIL=0/C16d OK/C19/C20 ok。

## R429（2026-12-06）旧表写站点修正、0x89e410 读写图与三汇合点 H3
- 任务2415(Card A HY4-free 请80/实际45轮，4.95min 无OVERTIME) 原判 0x7e3a2c 零写，主会话复算否证：literal 2c3a7e00 命中 4 处 .text，去重写站点 4 个（0x431a87/0x431b78/0x431b89/0x432614）；旧卡字节序写错为 7e3a2c00。
- 任务2416(Card B HY4-free 请80/实际20轮，2.33min 无OVERTIME)：0x89e410 15 命中=9 读+6 写；写源 esi/edi/0，无表地址常量，H3 保留。
- 任务2417(Card C HY4-free 请80/实际32轮，5.63min 无OVERTIME)：三汇合点 0x200 内 eax 间接调用 0，首 ret 0x778b9e/0x779dcc/0x77a04c；0x779da5/0x77a025 call 0x526420 隐式 eax，H1=0/H2=0/H3=3。
- 主会话 22/22+50/50+8/8 PASS；C16 floor715=2491/floor716=新节字节数重钉 sha；未改 EXE/FACT_INDEX、未启动 gamemd.exe、未整段 detail、无孤儿进程。

## R430（2026-12-06）旧表写点锚点校正、0x89e410 全局槽否定与 C16 重钉
- 任务2419(Card A HY4-free 请80/实际13轮，5.07min 无OVERTIME)：0x7e3a2c 四处写站点真实锚点 0x431a8a/0x431b78/0x431b89/0x432619（前两处 R429 登记偏移 +3/+5）；任务2421审计(13轮，4.93min)否证其零定义链，4/4 mov dst,ecx、0x431b80 251 E8，H3 保留但证据更正。
- 任务2420(Card B HY4-free 请80/实际12轮，3.98min 无OVERTIME)：六处 0x89e410 全为写绝对地址 0x89e410，H1 否定/H2 部分/H3 保留；仅 0x47aaee 前 0x100 与 0x7e1668 构造点共现。
- 主会话 34/34 复算 PASS；C16 floor716=2663/floor717=2427 重钉 sha；看板 255 行未达归档线；未改 EXE/FACT_INDEX、未启动 gamemd.exe、无孤儿进程。
## R431（2026-12-06）0x431b80 栈对象族、分配 thunk 与 max_turns 口径差异
- 任务2423(Card A HY4-free 旧口径请80/实派60轮/实际24轮，2.80min 无OVERTIME)：四写站点 ecx 来源 H3=4 弱保留；0x431b20 后 24B 无 call，0x47ae10 前提证伪。
- 任务2424(Card B HY4-free 旧口径请80/实派60轮/实际14轮，2.80min 无OVERTIME)：251 个 0x431b80 直调点 ecx 定义 LEA_STACK=229/NONE=18/MOV_REG=4，栈对象构造族 H1 强支持。
- 任务2425(Card C HY4-free 旧口径请80/实派60轮/实际21轮，4.17min 无OVERTIME)：0x7c8e17 push-1 thunk→0x7c9442 分配器；三处 [0x89e410]=esi 入表，0x47aded 出表，H1 强支持。
- 主会话 40/40 复算 PASS；C16 floor717=2426/floor718=2527 重钉 sha；看板 246 行未达归档线；max_turns=60 差异如实记录，R432 起显式 80；未改 EXE/FACT_INDEX、未启动 gamemd.exe、无孤儿进程。

## R431（补充裁定）审计卡挑战与主会话复算口径差异
- 任务2427(HY4-free 审计 请65/实际11轮，3.27min 无OVERTIME)：主会话规则D复算55/55 PASS。Card B 229/18/4直接线性口径复现、审计246/1/4对齐投票口径复现，17处差异均为错对齐；Card C thunk实为14字节，返回值紧接4条=6/6条=11，审计12/19未复现；Card A H3=4弱保留。
- 新增2.719；C16 floor718=2526/floor719=2496重钉sha；看板251行未达归档线；四件套wx备份+sha/CR断言写入；未改EXE/FACT_INDEX、未启动gamemd.exe、无孤儿进程。
## R432 治理双卡 + 静态 disp 分型收口
- 任务2429(HY4-free 请80/实7轮2.75min无OVERTIME)：C16_FLOORS 自动派生否决，15/15反事实攻击静默通过，推荐每轮重钉；3–5轮批量与C16b MAX=2冲突。
- 任务2430(HY4-free 请80/实12轮2.22min无OVERTIME)：R294–R429七类主题可独立版本化，F23/F35缺底数不动、86.19%不动、不绕过D7，V657最小bump路径。
- 任务2431(HY4-free 请80/实22轮4.57min无OVERTIME)：0x431b80 251 E8中246 LEA_STACK，disp 61种top3=22.4%，H2多模板，H3身份不可判。
- 主会话规则D复算全PASS；新增2.720/§1767/ABU R432；C16 floor719=2495/新增720=1587重钉sha；看板255行未达归档线；未改EXE/FACT_INDEX、未启动gamemd.exe、无孤儿进程。


## R433（2026-12-06）0x89E410 写零非配对、FACT 分类治理与 C16 重钉
- 任务2433(HY4-free 请80/实际15轮2.67min无OVERTIME)：0x47AAEE/0x47ADF6 分属两个同构清表函数，非 push/pop head 配对；15 处直接引用/反控0/六写点/47 E8 到 0x431b80=0 复算 PASS，冻结链转静态边界。
- 任务2434(HY4-free 请80/实际19轮5.32min无OVERTIME)：V657 75行/571709B/sha54ba09d8/13行不齐，coverage/function_atlas 0 命中；F01–F06 可版本化、F23/F35 缺底数、L59–L71 人工裁定；不 bump/不回填。
- 主会话规则 D 独立复算全 PASS；新增 2.721/§1768/ABV R433；C16 floor720/floor721 显式重钉；未改 EXE/FACT_INDEX、未启动 gamemd.exe、不整段 detail、无孤儿进程。
## R434（2026-12-06）清表函数调用方 H2、片段同构与 C11 可修缺口
- 任务2436(HY4-free 请80/实际7轮3.4min无OVERTIME)：0x47AAC0/0x47ADC0 各仅一 E8 调用点 0x4A837F/0x6BEA61，前 0x40 无 0x431b80 参数准备，H2 独立算法复用。
- 任务2437(HY4-free 请80/实际7轮2.22min无OVERTIME)：同构收窄为主干同构，A 尾 jmp+nop、B 尾 mov[head],edi+ret，归一后 18 差异。
- 任务2438(HY4-free 请80/实际21轮5.47min无OVERTIME)：C11 十二 id 12/12 可修缺行，R137 5 FAIL 过期。
- 主会话 _r434/verify_cards.py 20/20 PASS；C16 重钉；看板归档两节至 259 行；未改 EXE/FACT_INDEX、未启动 gamemd.exe、无孤儿。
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
