# R323H 静态本体证据：rmcache 同族消费者与低位 owner 区

## 待回答问题与区分判据

Q1（卡 A，1950）：除已知 0x595ce0 RandomMap 枚举体外，是否还有第二个静态体引用同一 rmcache 字符串族或消费 0x7ed94c 派生虚表槽？H1 要求至少两个严格体命中精确字符串起始地址或 vptr 写，并有 PE 字符串或 symbols.json 锚点；H2 为仅一个体或全是非代码工件。

Q2（卡 B，1951）：未测过的低位 owner 区 0x87cb90 至 0x87cb97 是否存在可写入或可连接 0x7d482c 设施的静态数据流？H1 要求精确解码操作数写入且有符号锚点或寄存器栈流；H2 为零引用、零写入或仅非代码工件。

## 语料完整性

gamemd.exe、insn.tsv、symbols.json 的 sha256 与 R323G 相同；规则 D 复算见 _r323h/lead/verify.txt，69/69 PASS。未启动 gamemd.exe、未整段 detail 反汇编、未做动态工作。两张免费执行卡 Task 1950 与 1951 均申请 80 轮，wait 分别报告 10 轮 7.90 分与 26 轮 3.72 分，均无 OVERTIME；子代理最终自报 5 轮与 22 轮，与 wait 口径不一致，如实记录。LEAD_LOCK 追加 YY 段。

## Q1 判词 H1（订正）

- 0x7ed94c 派生虚表八槽实测为 0x5ad480、0x5aca60、0x5acbe0、0x5ac4c0、0x5acc90、0x5ac4f0、0x5ac510，第七槽 0x7ed968 为非函数常量 0x3eaaaaab；symbols.json 精确命中 DynamicVectorClass 的 vfunc0 至 vfunc6。
- 精确 PE 字符串起始地址：0x82bb0c rmcache\*.mmp、0x82bb1c rmcache、0x82bb24 RandomMap、0x82bb44 RandMap.Map、0x82bb50 Random Map。五处均有 Prev=00 与 Next=00，排除串中误锚。
- TSV 全表一次流式统计：字符串族解码引用在 8 个严格 ret 界体中命中；唯一含 vptr 0x7ed94c 写的体仍是 0x595cd2 至 0x595fa7，写点 0x595cf4。新增的 7 个严格体只命中字符串起始地址，未写 0x7ed94c；其中 0x597755 至 0x5979f4、0x597a2b 至 0x597cf1、0x597d5a 至 0x597f31 与 0x5c13ca 至 0x5c1465 在 symbols.json 0x400 字节内有 nearby 锚点，最近分别对应 MapSeedClass vfunc2、vfunc1、vfunc4 与 MultiplayerBattleTeam vfunc0，但不把 nearby 误报为函数精确命名。
- 判词 H1 只表示同族字符串消费者不少于 2 个；虚表消费证据仍是 0x595cf4 vptr 写与 0x595d5f、0x595dc2 的 slot +8 调用。间接 displacement 0x8 全表 1714 行，未凭 displacement 单独断言槽目标。
- 主会话订正卡 A 报告体边界 0x595fa7 至 0x5952ff 的倒置显示：按 ret 界体元组其内部首字段为 0x595fa7、第二字段为 0x5962ff，主会话复算已按 0x5962ff 记录。

## Q2 判词 H2

- 1,392,706 行 TSV 中，0x87cb90 至 0x87cb97 八个字节地址的精确解码操作数引用全为 0，写指令全为 0；伪目标 0x87cb8f 命中 0，伪站点 0x7d482e 行数 0。
- 对照上下文的 40 行 0x87cbXX 解码引用全部落在 0x87cb00、0x87cb08、0x87cb0c、0x87cb10、0x87cb14、0x87cb20、0x87cba0、0x87cba4、0x87cb98、0x87cb9c、0x87cba8 与 0x87cbac；低位八字节没有任何引用。
- 初始化非代码段中低区目标的 LE32 aligned=0、unaligned=0；低区本身超出所有 PE section 虚拟跨度，卡 B 关于脚本调试中 COFF NumberOfSections 偏移与 TSV 地址映射的备注未被采纳为证据，判词只依赖独立复算。

## 产物与轮次

- 卡 A：_r323h/cardA/evidence.py、result.txt、SUMMARY_A.md；脚本 sha ada9718c0f087eacaadcb9f474091d728550b77a88bd4b1d6876f6c90c0dcf11；报告 sha 8bf56edf325d0261201379ebbb56fa4d3e9f2391eafd83fbdd7392da24654782；6/6 控制 PASS，引用字节 5913/5913 匹配。
- 卡 B：_r323h/cardB/evidence.py、result.txt、SUMMARY_B.md；脚本 sha c6361bcbbcbabee1e0cae40d148b8cd1aafaed2d3dc29e04748a34b3167f4dbe；报告 sha 501871c1f65978def1c8b4bbf541d7137833f78c68aa7576c3665f6fd8839a9d；3/3 控制 PASS，引用字节 2/2 匹配。
- 主会话复算：_r323h/lead/verify.txt 69/69 PASS；所有卡产物 CR=0、反引号=0。

## 排除与仍缺证据

- 已排除：低位 0x87cb90 至 0x87cb97 的解码写入链和指针工件；对 rmcache 字符串族的单一消费者解释；卡 A nearby 锚点被误作精确函数命名。
- 仍缺：新增字符串消费者是否真的使用 DynamicVectorClass 槽分派；MapSeedClass 与 MultiplayerBattleTeam 在相应体中的精确语义；0x7d482c 上层触发入口。动态项仍留 win-main。
- 本轮未改门禁、FACT_INDEX 或任何旧轮目录。
