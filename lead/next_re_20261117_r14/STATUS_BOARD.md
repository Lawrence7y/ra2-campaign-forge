## R323X / 静态本体：替补构造槽归属与绝对派发带
- 两问：0x66713f 与 0x667162 两处 0x477db0 前置 vptr 写是否属于独立 peer 类；绝对 dword ptr 间接派发单元落在 0x7e1100..0x7e1400 是否绑定两个构造 peer。判词 H2 SAME_OBJECT / NO_BINDING。
- 四个构造调用点 0x665fe8、0x66607d、0x66713a、0x66715d 的 lea ecx 均来自唯一 ESI 基址 0x66565c；db0 槽 0x13c8 与 0x13f0 由 0x66714a 和 0x667157 标量写连入同一对象尾部，0x1c 步长在 be0 组出现 35 次。
- 1460 行绝对间接调用读取 190 个 .rdata 单元，全部 LE32 落在 .text 范围，零命中 0x665fe8、0x66607d、0x477be0、0x477db0 及假控；符号零重叠。审计同意并指出按指令地址字面解释该带为空 H3。
- 免费执行卡 2024 55 轮 6.03 分、2025 19 轮 3.32 分，审计卡 2026 37 轮 4.30 分，均申请 80 轮且无 OVERTIME；主会话规则 D 复核 48/48 PASS，修正了卡片 A 的循环步长论证。
- 看板 236+5=241 行，无需归档；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r323/EVIDENCE_R323X.md。
## R323Y 静态主攻与四件套

- 问题一：0x477db0 与 0x477be0 严格函数体是否初始化不同字段族。裁定 H1：0x477db0 体 0x477da8..0x477e0a 共 32 行、11 条 esi 内存写；0x477be0 体 0x477bd9..0x477c0e 共 22 行、6 条写。仅 0x477db0 写 0x7e4e78、[esi+0x14] 立即数 0xa 和 [esi+0x10] 立即数 0，故字段族不同。
- 问题二：0x66714a 与 0x667157 是否同一 esi 父对象尾字段。目标侧 H1，来源侧 H3：两处均写 esi 偏移 0x13e8 和 0x13ec，父体内各 1 次写、0 次读、无虚表样立即数；但最近全源寄存器写入是 0x665663 xor ebx, ebx 和 0x6664e3 mov ebp, 0x3ff00000，源流仍未决。
- 免费 HY4 执行卡 2028 16 轮 3.65 分钟、2029 18 轮 1.93 分钟、审计卡 2030 22 轮 4.05 分钟，均申请 80 轮且无 OVERTIME；审计卡 A AGREE，卡 B DISAGREE H3。主会话规则 D 独立复算 _r323/lead/ruleD_recompute_y.py 33/33 PASS。证据 _r323/EVIDENCE_R323Y.md。
- 看板 242+4=246 行，无需归档；无启动、无整段 detail、无动态推断、无孤儿进程；门禁与 FACT_INDEX 未改。
## R323Z 静态主攻与四件套

- 问题一：0x665663 xor ebx,ebx 与 0x6664e3 mov ebp,0x3ff00000 是否为两处 store 的最后线性写入。裁定 H1 仅线性序：父体 1628 行、44 次 ebx/ebp 写，两 store 前最近写入确为这两处，但中间有 105 与 56 条跳转/调用/ret，不证明支配。
- 问题二：[esi+0x10]/[esi+0x14] 是否连到尾字段。裁定 H2：0x477db0 写 [esi+0x14],0xa 与 [esi+0x10],0；父体 0x66567c/0x66567f 写这两个偏移，另有 0x13e8/0x13ec 尾字段，四个位移各 1 写 0 读且无 0x7e 样立即数，旧 H1 猜测被否决。
- 免费 HY4 执行卡 2032 29 轮 5.70 分钟、2033 11 轮 3.58 分钟，均申请 80 轮且无 OVERTIME。主会话规则 D 复算 25/25 PASS、终检 31/31 PASS；Card B 摘要行数偏差已归因于首稿跳过首行，最终 result 与字节级计数均为 1392706。证据 _r323/EVIDENCE_R323Z.md。
- 看板 248+6=254 行，无需归档；无启动、无整段 detail、无动态推断、无孤儿进程；门禁与 FACT_INDEX 未改。
## R323AA 静态主攻与四件套

- 问题一：全语料中 base esi 且位移 0x10/0x14/0x13e8/0x13ec 的访问是否仍限于父体四次写入。裁定 H1：共 3769 条，写 1623、读 1939、其他 207，父体外 3765；0x66fe06 与 0x66fe0c 读出尾字段，0x66fe26 以 fstp 写 0x13e8，旧结论仅适用于严格父体。
- 问题二：0x665663 与 0x6664e3 是否在解码 CFG 中支配两处 store。裁定 H1：排除首条 ret 后有 111 块、112 边、111 可达块，一次迭代收敛；两 writer 均支配对应 store，store 同在 B105 且只有 B104 一条进入边。该结论不含动态执行序。
- 免费 HY4 执行卡 2035 26 轮 8.78 分钟（最小预算 8 分钟，标记 OVERTIME）、2036 24 轮 3.87 分钟，审计卡 2037 15 轮 4.65 分钟，均申请 80 轮。主会话规则 D 复算 27/27 PASS；审计同意两张执行卡，并指出 fstp 按严格语义应算存储。证据 _r323_aa/EVIDENCE_R323AA.md。
- 看板 254+4=258 行，无需归档；无启动、无整段 detail、无动态推断、无孤儿进程；门禁与 FACT_INDEX 未改。

## R323AB 静态主攻与四件套

- 问题一：0x66fe06、0x66fe0c、0x66fe26 是否落在单一 ret 界定体并与父体尾字段同属一条静态基址链。裁定 H1：共同体 0x66d527..0x671e8b 共 5069 行、两条边界 ret；esi 于 0x66d547 一次建立，至 0x66fe26 无基址重写；全库 base esi 的 0x13e8/0x13ec 恰好 5 行，父体 2 写、消费体 3 次访问，位移字节一致。
- 问题二：0x7e4e78 与 0x7e4db8 的 PE 槽字节和直接调用交叉引用是否支持既有虚表与构造体结论。裁定 H1：0x7e4e78 七槽匹配 ?$DynamicVectorClass@H，修正锚点 0x477df3/0x477df9/0x477e00 精确唯一，七槽目标零直接调用，消费体内无槽目标或构造锚点。
- 免费 HY4 执行卡 2039 19 轮 3.53 分钟、2040 12 轮 1.65 分钟，审计卡 2041 23 轮 3.93 分钟，均申请 80 轮且无 OVERTIME。主会话规则 D 复算 51/51 PASS，反控 49/51 PASS；审计同意两卡但先修正自身两处脚本分类错误。证据 _r323_ab/EVIDENCE_R323AB.md。
- 看板 260+4=264 行，无需归档；无启动、无整段 detail、无动态推断、无孤儿进程；门禁与 FACT_INDEX 未改。
## R323AC 静态主攻与四件套
- 问题一：三个严格消费者体能否从 RTTI 描述符具名 12 字节记录设施。裁定 H3：三体 105/57/102 行内零解码 vptr 写、零 RTTI 命名命中、七条全局引用与 84 条地址引用；符号库 4174 命名候选与 1285 间接命名地址均未被严格体解码操作数绑定，PE 邻近字符串零命中。
- 问题二：0x66d547 mov esi,ecx 是否支配三处尾访问。卡判 H2，因体内另有 0x671e41 与 0x671e86 两条 esi 写；主会复算确认更窄事实：在 319 块、538 边且全可达的 ret 片段中 writer 块支配全部三个尾访问块，两条后续写在尾访问线性位置之后。
- 免费 HY4 执行卡 2043 15 轮 9.15 分带 OVERTIME、2044 10 轮 3.77 分，审计卡 2045 20 轮 3.68 分且 8/8 AGREE，均 magpie-anthropic work/cn:hy4flash-free；主会规则 D 19/19 PASS 并复核审计哈希与零 CR 零反引号。
- 看板归档最早两段至 245 行后追加本条，CR=0；无 gamemd 启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r323/ac/EVIDENCE_R323AC.md。

## R324 静态主攻与四件套

- 问题一：ret 界定片段 0x66d527..0x671e8b 中 0x66d547 写块是否被条件 esi/ecx 定义或 may-clobber 路径绕过。裁定 H1：5069 行、3 条 esi 写、982 条 ecx 写、983 条条件写、719 次直接 call、65 条直接 jmp、0 条寄存器间接 call/jmp；主会 CFG 1012 块 2042 边且全可达，写块在三个尾访问支配集中，移除写块后 0 条条件定义可达尾块。卡 A 的 1014 块 2044 边为另一 leader 口径，两者结论一致。
- 问题二：四个全局地址 0x87cb98/0x87cb9c/0x87cba0/0x87cba4 的严格 owner 与计数写入。裁定 H2：13 条精确引用、5 个 owner；0x87cba4 有 3 读 0 写且分属 3 个 owner，0x87cb98/0x87cb9c 各 4 读 0 写分属 2 个 owner，0x87cba0 有 2 读 0 写分属 1 个 owner；两个 owner 建立基址寄存器。PE 实值 3/7/120/10；旧正控地址缺失、低 0x100 同操作数行如实保留。
- 免费 HY4 执行卡 2047 18 轮 1.98 分、2048 23 轮 6.08 分，审计卡 2050 21 轮 2.63 分，均申请 80 轮且无 OVERTIME；2049 为过期卡身份同会话内替换。主会规则 D 42/42 PASS，反控 40/42 PASS，审计 10/10 AGREE。
- 看板先归档最早两段后追加本条，CR=0；无 gamemd 启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r324/EVIDENCE_R324.md。

## R325 静态主攻与四件套
- 问题：读取 0x87cba4 的三个严格 owner 的 caller body 是否有非精确或寄存器间接写入同一计数全局。结论 H1-no：零精确写，三行仍为读；0x7d4b2c、0x7d4b46、0x7d5971 的寄存器间接写指向 0x87cb98/0x87cb9c 所指的 12 字节记录数组，不是全局计数槽。
- 免费 HY4 执行卡 2052 17 轮 7.25 分钟、2053 46 轮 5.03 分钟，审计卡 2054 30 轮 3.60 分钟，均申请 80 轮且无 OVERTIME；审计 4 AGREE 1 DISAGREE 0 UNSUPPORTED。
- PE 锚点 0x87cb90 映射文件偏移 0x47cb90，前六个 dword 为 8/0/3/7/120/10，四个目标 dword 为 3/7/120/10。主会话规则 D 复算 24/24 PASS，反控 22/24 FAIL。
- 无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r325/EVIDENCE_R325.md。
## R328 静态主攻与四件套

- 问题一：两组记录数组写入是否来自同一解码原点。裁定 H1：0x7d4b0f/0x7d4b15 与 0x7d5952/0x7d5958 均加载 0x87cb98/0x87cb9c，12 字节位移链在 0x7d4b20/0x7d4b23/0x7d4b29 与 0x7d5965/0x7d5968/0x7d596e 成形；第二组 0x7d5976/0x7d597c 尾部重载在 0x7d5971 写入之后，不冒充写前定义。
- 问题二：三处 count 读取 0x7d48de/0x7d4b96/0x7d5a32 的首个消费。裁定 H1：均为 12 字节步长 lea 对，分别为 0x7d48ea/0x7d48ed、0x7d4ba9/0x7d4bac、0x7d5a44/0x7d5a47，均在同一 owner 窗口且 ret、call、ecx 重定义之前。
- 免费 HY4 执行卡 2056 33 轮 8.62 分钟带 OVERTIME、2057 15 轮 2.55 分钟，审计卡 2058 17 轮 4.22 分钟，均申请 80 轮；主会话规则 D 85/85 PASS，反控 83/85 PASS，审计计数 2 AGREE 0 DISAGREE 2 UNSUPPORTED。
- 看板 257+6=263 行，无需归档；无启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r328/EVIDENCE_R328.md。
## 第 323 轮 R323 静态本体收口
- 主攻静态：Q1 判 H2，三个 count reader 严格 ret 窗口内无 count 对对象字段 0x50 的容量比较；0x7d48e4 的字段载入进入 stride lea，0x7d48f0 比较的是循环游标。Q2 判 H1，两族字段源为 0x7d4b26 mov edx,[esi+0x50] 与 0x7d596b mov edi,[esi+0x50]，owner 内无 [reg+0x50] 目的存储。
- 免费 HY4 执行卡 task 2060 用 19 轮 3.03 分钟交付 Q1；task 2061 用 24 轮 6.02 分钟交付 Q2；审计卡 task 2062 用 10 轮 2.40 分钟交付 AGREE 6，主会话复算确认。规则 D 正向 51/51，负控 50/51。证据 _r329/EVIDENCE_R329.md。
- 看板 263 行触发归档：最早两段移入 BOARD_ARCHIVE.md；本轮追加后 STATUS_BOARD 255 行，CR 0/2952 不变。无 gamemd 启动、无整段 detail 反汇编、无动态推断、无门禁/FACT_INDEX 改动。
## 第 330 轮 R330 静态本体收口
- 主攻静态：Q1 判 H2，字段 0x50 两族写者的 esi 来源分歧：家族 1 在 0x7d4b26 前有 0x7d4a73 与 0x7d4aa4 两条 esi 定义且存在绕过 0x7d4aa4 的路径；家族 2 在 0x7d596b 前仅 0x7d58fb 一条。Q2 判 H1，0x7d48a0 存储、0x7d488d 比较与 0x7d48de 计数读取同属 owner 0x7d482b..0x7d4974，共享 0x7d4886 建立的 esi 基址。
- 免费 HY4 执行卡 2064 用 11 轮 1.92 分钟、2065 用 10 轮 3.65 分钟，审计卡 2067 用 17 轮 5.82 分钟，均申请 80 轮且无 OVERTIME；审计计数 6 AGREE 3 DISAGREE 0 UNSUPPORTED，主会复算确认三项 DISAGREE 分别关于端点标签、占位符字节与内部跳转计数。
- 规则 D 正向 62/62 PASS，负控 61/62 仅翻转语料哈希断言。看板 255 行无需归档，追加后 261 行，CR 0 不变；无 gamemd 启动、无整段 detail 反汇编、无动态推断、无孤儿，门禁/FACT_INDEX 未改。证据 _r330/EVIDENCE_R330.md。

## 第 331 轮 R331 静态本体收口
- 主攻静态：Q1 裁定 0x7d140b 与 0x7c9430 均为有界资源分配辅助，不是构造函数；0x7d140b 严格体 37 行、自身零 vptr 式立即写，0x7c9430 严格体 5 行并经 0x7c9442/0x7c946e 解码出分配族证据，vptr 式存储只在 0x7d13fc。Q2 裁定 H1 窄口径：0x7dc703 与 0x7cd904 调用后均为 pop ecx/pop ecx，之后无 eax 使用，两个严格 caller body 内 field-0x50 命中均为 0。
- 免费 HY4 执行卡 task 2069 用 24 轮 6.27 分钟交付 Q1，task 2070 用 19 轮 3.75 分钟交付 Q2，审计卡 task 2071 用 77 轮 21.47 分钟且带 OVERTIME，返回 13 AGREE 0 DISAGREE 0 UNSUPPORTED；三卡均申请 80 轮。等待命令曾超过 600 秒前台上限，最终回收成功，无孤儿残留。
- 主会话规则 D 复算 47/47 PASS，负控翻转行数断言后 46/47 PASS。审计 DISAGREE 已逐项复算：body 行数以主会话复算 26/80 为准，PE 锚点以解码行前缀为准，SUMMARY_B 反引号已去除。
- 看板 259 行无需归档，追加后 263 行，CR 0；无 gamemd 启动、无整段 detail 反汇编、无动态推断、无孤儿，门禁/FACT_INDEX 未改。证据 _r331/EVIDENCE_R331.md。
## 第 323 轮 R323-R2 静态本体收口
- 主攻静态：Q1 判 H2，0x7d13fc 是 0x7d13f8 三行 helper 内的第二条指令，全语料直接调用数为 0；三个 field-0x50 链首经 0x7d140b 和 0x7d144a 间接到达，属共享 helper 而非直接同族构造器链接。Q2 判 H1 窄口径，0x7c94b3 精确编码绝对槽调用 0x7e1278，0x7c9461 直接调用 0x7d06e8，但 0x7e1278 静态 raw32 为 0x00410c70，槽运行目标未决。
- 免费 HY4 执行卡 task 2073 用 19 轮 3.33 分钟、task 2074 用 15 轮 5.27 分钟，审计卡 task 2075 用 18 轮 5.68 分钟，均申请 80 轮且无 OVERTIME；审计 10 AGREE 4 DISAGREE 1 UNSUPPORTED，例外均为子条目，主会话复算确认。
- 规则 D 39/39 PASS，负控通过。看板 265 行触发归档：最早两段移入 BOARD_ARCHIVE.md；本轮追加后 STATUS_BOARD 257 行，CR 0/2952 不变。无 gamemd 启动、无整段 detail、无动态推断、无孤儿，门禁/FACT_INDEX 未改。证据 _r323/r2/EVIDENCE.md。

## 第 323 轮 R323-S3 静态本体收口
- 主攻静态：Q1 判 H2。0x7d13bf 所在严格 ret 有界体经审计与主会话复算更正为 0x7d1386..0x7d13d5 共 29 行，前界 ret 0x7d1385、后界 ret 0x7d13d5；full body 内 field-0x50 读写 0、vptr 立即写 0、对已知 owner 直接调用 0，vptr 写仍只在独立 helper 0x7d13f8..0x7d140a 内的 0x7d13fc。Q2 判 H3。槽 0x7e1278 的静态 raw32 0x00410c70 无解码行，是 0x410c6b 指令 8b0d78e9a800 的末字节，不能建立严格体，也没有与 0x7d06e8 重试回调的静态调用关系。
- 免费 HY4 执行卡 task 2077 用 10 轮 2.7 分钟交付 Q1，task 2078 用 56 轮 12.17 分钟交付 Q2 且带 harness OVERTIME，审计卡 task 2079 用 37 轮 10.18 分钟且带 harness OVERTIME；三卡均申请 80 轮。审计 8 AGREE 4 DISAGREE，主会话复算确认四个 DISAGREE 均为 A 的 body 截断及审计时 B 摘要未落盘，后者已由后续 SUMMARY_B.md 补齐。
- 规则 D 44/44 PASS，负控强制翻转后 43/44 PASS 且仅 body_exact_rows FAIL。四件套追加后看板行数不超 300，CR 全数保持；无 gamemd 启动、无整段 detail 反汇编、无动态推断、无孤儿残留，门禁/FACT_INDEX 未改。证据 _r323/s3/EVIDENCE.md。
## R332 静态主攻与四件套
- 问题一：0x7cd87a 的严格 caller body 是否把 0x7d13bf helper 路径接入已知 field-0x50 家族。裁定 H2：体 0x7cd80f..0x7cd90b 共 81 行，field-0x50 访问 0、vptr 立即写 0、已知 owner 直接调用 0，调用前仅 push 0x1c。
- 问题二：0x7d1063 与 0x7d33df 到 0x7d06e8 的参数源是否与 0x7c9442 同族。裁定 H2：严格体 125 行与 54 行，均无对 0x7c9442 或 0x7c946e 的直接调用，参数由栈槽局部算术形成。
- R332-A、R332-B、R332-AUD 申请 80 轮；MAX_SUBAGENTS=0，主会话执行与独立复算，无子代理轮次与 OVERTIME。规则 D 正控 23/23、负控 3/3。看板 262 行无需归档，追加后不超 300。无 gamemd 启动、无整段 detail、无动态值、无孤儿，门禁/FACT_INDEX 未改。证据 _r332/EVIDENCE_R332.md。

## R333（2026-12-05）静态收口
- 主攻：Q1 H2 定长 0x1c 分配链无 ECX 指针传递；Q2 H1 全局 0x87c584 与 0xb78b9c 有写者并接入 0x7c946e 体，0xb782c4 有较弱 call-path 证据。
- 调度：任务 2082、2083、2084 分别用 63、39、24 轮，均申请 80 轮，无 OVERTIME；主会话规则 D 28/28 正控、5/5 负控；执行卡 A 前驱 ret 标签已纠正。
- 产物：_r333/EVIDENCE_R333.md；无 gamemd 启动、无 whole-text detail、无动态推断、无门禁或 FACT_INDEX 改动。

## R334（2026-12-05）静态收口
- 主攻：Q1 H2，0x1c 尺寸类项是 R6028 堆错误字符串而非具名记录；唯一 0x7d1386 调用点不消费分配器 EAX 返回值。Q2 H3，两个全局写者所在严格体无具名分配器或配置调用，0x7cf77f 的全局状态消费包装仍未具名。
- 调度：任务 2087、2088、2089 分别用 24、9、16 轮，均申请 80 轮，无 OVERTIME；主会话规则 D 46/46，审计主张复算 17/17；2089 曾两次 OOM 后限内存重跑成功。
- 产物：_r334/EVIDENCE_R334.md；看板先归档最早两段，CR 全保持，无 gamemd 启动、无 whole-text detail、无动态推断、无门禁或 FACT_INDEX 改动。

## R335（2026-12-05）静态收口
- 主攻：Q1 H2，PE 导入表确认 0x7e1278 HeapAlloc、0x7e1298 HeapCreate、0x7e1190 HeapDestroy，0x7cf77f 与 0x7cf6b1 严格体为具名堆 API 路径；Q2 H2，0x7cd885 所在 81 行严格体无 field-0x50 引用且无分配器 EAX 移交。
- 调度：任务 2091 42 轮且有 OVERTIME 备注，2092 13 轮，2093 最终报告 11 轮、harness 记 17 轮，均申请 80 轮；主会话规则 D 38/38 PASS，审计支持 H2 并纠正两处口径遗漏。
- 产物：_r335/EVIDENCE_R335.md；看板先归档最早两段，CR 全保持，无 gamemd 启动、无 whole-text detail、无动态推断、无门禁或 FACT_INDEX 改动。

## R336（2026-12-05）静态收口
- Q1 H2：0x7cf794 把 HeapAlloc 的 EAX 写 0xb78b98，0xb78b9c 是 0x7cf6ca 的 HeapCreate 句柄；0x7cf6ed 严格体以 +0xc 和步长 0x14 消费 0xb78b98，末尾走 HeapFree。
- Q2 H2：0x7cd835 GetVersion 后写 0xb781d0/0xb781cc/0xb781c8；0x7cf6b1 与 0x7d1386 起始 29 行均不读这三个全局，否定直接参数关联。
- 调度：免费 HY4 任务 2095 20 轮、2096 15 轮，均申请 80 轮无 OVERTIME；审计 2097 等待超 10 分钟转后台；其子进程仍运行时按精确 PID 终止，终止后子代理状态为失败且无结论采信。主会话规则 D 复算 PASS，排除 raw E8 假阳性。
- 产物：_r336/EVIDENCE_R336.md；看板先归档最早两段，CR 全保持，无 gamemd 启动、无整段 detail、无动态推断、无门禁或 FACT_INDEX 改动。
## R337（2026-12-05）静态收口
- Q1 H2：0xb78b94 全语料 16 引用、4 个读-改-写者（0x7cf7a3/0x7cfae1/0x7cfebc/0x7d0381），a3948bb700 为 0，否定单一 writer；0x14 步长字段 +0xc 推给 VirtualFree、+0x10 推给 HeapFree 作 lpMem，页粒度区间扫描在 0x7cf7d5/0x7cf7fb/0x7cf805 得到独立佐证。
- Q2 H1：0xb781d0/0xb781cc/0xb781c8 全语料各 1 引用均为写者，读者 0；IAT 0x7e1288 解析为 GetVersion，三条写者原始编码各 1 次，读者编码 0 次。
- 调度：免费 HY4 任务 2099 22 轮、2100 20 轮，均申请 80 轮无 OVERTIME；MAX_SUBAGENTS=3 并发两卡，无审计卡；主会话规则 D 双哈希、16 引用、4 写者、29 行字段映射、读者 0 全部 PASS。
- 产物：_r337/EVIDENCE_R337.md；看板 246 行无需归档，CR 全保持，无 gamemd 启动、无整段 detail、无动态推断、无门禁或 FACT_INDEX 改动。
## R338 · 2026-12-05 · 生产端字段与增减调用者
- Q1 H1/H2：0x7cfe1c..0x7cfecc 中 0x7cfe78 HeapAlloc 写入 [esi+0x10]，0x7cfe92 VirtualAlloc 写入 [esi+0xc]，0x7cfe44 HeapReAlloc 后 0x7cfe55 写回 0xb78b98。Q2 H1：inc 写者 0x7cfebc 唯一直接调用者 0x7cfbdf，dec1 写者 0x7cfae1 三个移除侧调用者，and 写者为重置，dec2 零直接调用。
- 免费 HY4 任务 2102 用 10 轮、2103 用 16 轮，均申请 80 轮且无 OVERTIME；主会话 25/25 PASS。产物 _r338/EVIDENCE_R338.md；看板 251 行无需归档，CR 全保持，无 gamemd 启动、无整段 detail、无动态推断、无孤儿进程，门禁/FACT_INDEX 未改。
## R339 · 2026-12-05 · HeapCreate 唯一写者与 0xc4 二级索引
- Q1：0xb78b9c 语料 17 引用中唯一写者 0x7cf6ca（a39c8bb700），紧跟 0x7cf6c2 HeapCreate IAT 调用；写者体 0x7cf6b1..0x7cf6e8 唯一直调 0x7cd868。插入入口 0x7cfb13 三直调 0x7c9484/0x7d0fb6/0x7d33ab；0x7cfbdf 为体内落入点零直调。
- Q2：reset 0x7cf79c 与 dec2 0x7d02be 零 rel32 直调，0x7cf799 jne 0x7cf79c 为唯一转移。0xc4 位操作 4+1 条，基址为记录 +0x10、索引 esi 或 0xb78b88、位界 0x20/0x3f，与 0x14 步长数组不同源，H1 结构部分成立、调用途径未决。
- 免费 HY4 任务 2105 用 35 轮、2106 用 17 轮，均申请 80 轮且无 OVERTIME；审计 2107 用 25 轮报 OVERTIME 且报告截断。主会话规则 D 28/28 PASS。产物 _r339/EVIDENCE_R339.md；看板 254 行无需归档，CR 全保持，无 gamemd 启动、无整段 detail、无动态推断、无孤儿进程，门禁/FACT_INDEX 未改。
## R340 · 2026-12-05 · CRT 入口实证与 reset/dec2 入口闭包
- Q1：0x7cd80f 为 PE AddressOfEntryPoint，RVA 0x3cd80f 加 ImageBase 0x400000；入口字节 55 8b ec 6a ff，RVA 全文件 1 次。0x7cd83f 至 0x7cd868 写四个版本全局后调用 HeapCreate 包装，R339 零静态引用保留项改判。
- Q2：0x7cf79c 仅 0x7cf799 jne 显式前驱；0x7d02be 零分支零指针，静态不可达上游未决。0x7cf7bd 更正为读取，0xb78b94 写 1 读 15。
- 免费 HY4 任务 2109 用 17 轮、2110 用 7 轮，无 OVERTIME；deepseek 审计 2111 用 21 轮报 OVERTIME，主会话规则 D 复算全 PASS。产物 _r340/EVIDENCE_R340.md；看板 258 行无需归档，CR 全保持，无 gamemd 启动、无整段 detail、无动态推断、无孤儿进程，门禁/FACT_INDEX 未改。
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
