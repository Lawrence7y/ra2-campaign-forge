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
