# R323G 静态本体证据：owner-global 写入面与 DynamicVector vfunc[2] 设施绑定

## 待回答问题与区分判据

Q1（卡 A，1947）：能否从相邻 owner 全局 0x87cb98/0x87cb9c 的命名初始化体找到写入链，从而给 0x7d482c 上层触发一个静态入口？H1 要求命名或命名邻近体以 new、malloc、GetProcAddress 返回值或虚表派生值写入 owner 全局并流向 0x87cba0/0x87cba4；H2 为无此类写入链。本轮独立于前几轮的 PE 结构、decoded operand、direct edge、near jump、raw dword、间接分派与表存储口径。

Q2（卡 B，1948）：0x7ed94c 派生虚表槽读取是否一致，vfunc[2] 0x5acbe0 能否绑定到具体游戏设施？H1 要求具名设施体中的一致槽分派且可识别操作，H2 为仅无具名站点或槽索引矛盾。静态命名仅允许 symbols.json 精确锚点与 PE 字符串。

## 语料完整性

- gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476。
- _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1,392,706 行。
- out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688。
- PE ImageBase 0x400000，5 节。未启动 gamemd.exe；未做动态取证；未对整段 .text 开启 detail 反汇编。

## Q1：判词 H2（主会话规则 D 复算确认）

- 1,392,706 行 TSV 中，16 个全局字节地址的精确操作数命中共 13 行：0x87cb98 四处、0x87cb9c 四处、0x87cba0 两处、0x87cba4 三处；非对齐邻位 0x87cb99..0x87cb9f、0x87cba1..0x87cba3、0x87cba5..0x87cba7 全为零。
- 8 处 owner 全局命中全为读取：0x87cb98 在 0x7d4b0f、0x7d4b31、0x7d5952、0x7d5976；0x87cb9c 在 0x7d4b15、0x7d4b37、0x7d5958、0x7d597c。owner 写入数为 0，因此无 new/malloc/GetProcAddress/虚表派生值经 owner 全局流向 0x87cba0/0x87cba4，0x7d482c 的上层触发链仍无静态入口。
- 引用所在严格体 0x7d482c、0x7d4a10、0x7d4b92、0x7d58f0、0x7d5a2e 均无 0x400 字节内符号锚点；最近符号 __non_rtti_object:vfunc1@0x7d2f57 距离引用至少 0x193b 字节，设施保持 UNNAMED。
- 卡 A 自报控制 4/4、13 处引用字节 13/13；主会话复算全局计数、owner 写入数 0、伪地址 0x7d482d 无全局引用，判词一致。注意卡 A 诚实订正：0x7d482d 在 TSV 中有一条非全局 mov ebp,esp，卡面零行期望收窄为零全局引用行。

## Q2：判词 H1（主会话规则 D 复算确认）

- TSV 中 0x7ed94c 精确命中一处：0x595cf4 字节 c74424184cd97e00，mov dword ptr [esp+0x18],0x7ed94c。已初始化数据中 0x7ed954 原始 dword e0cb5a00，即槽 +8 指向 0x5acbe0。
- symbols.json 中 vtable_va=007ED94C 精确匹配一个 classes 项 ?$DynamicVectorClass@PAU_WIN32_FIND_DATAA@@，vfunc[1]=0x5aca60、vfunc[2]=0x5acbe0；伪地址 0x7ed94d 精确匹配 0。
- 0x595d5f 字节 ff5008，call dword ptr [eax+8]；eax 于 0x595d57 从 [esp+0x20] 载入，该槽由 0x595cf4 写入 0x7ed94c，故解析目标 0x5acbe0。无直接 E8 调用 0x5acbe0，只有该虚分派；无矛盾槽索引。
- 设施绑定来自 PE 字符串与代码引用：0x595d1c push 0x82bb0c，PE 该地址为字符串 rmcache\\*.mmp，紧邻 rmcache、RandomMap、RandMap.Map、Random Map。主会话复算字节和相邻字符串均成立。这是静态字符串锚点，不是 symbols.json 函数命名；0x595ce0 保持 UNNAMED，设施语义判为 RandomMap 随机地图缓存枚举。
- 0x5acbe0 体 0x5acbe0..0x5acc84 共 67 行：0x5acbf2 写 [esi+0xc]=0，0x5acc02 调 0x7c8e17 按 ebp*4 分配，0x5acc12 写 [esi+0xc]=1，0x5acc2e..0x5acc38 逐元素复制，0x5acc49 调 0x7c8b3d 释放旧数组并将 [esi+4] 清零，0x5acc5a 写新数组、0x5acc62 写 ebp 到 [esi+8]、0x5acc65 写 [esi+0xd]。语义为 reserve/grow，并非卡面举例的 clear/reset/destructor；H1 的设施绑定与槽一致性部分成立，具体语义按实测订正。
- 卡 B 自报控制 5/5、152 引用 151 匹配 0 不符；主会话复算字节、符号、唯一 vptr 写、零直接 E8、伪站点 0x595d60 零行、PE 字符串、复制体语义，判词一致。

## 卡任务号与实际轮次

- 免费执行卡 1947（R323G_CARD_A，magpie-anthropic work/cn:hy4flash-free，申请 80 轮）：wait 报告 26 轮、3.50 分，无 OVERTIME。交付 _r323g/cardA/evidence.py、result.txt、SUMMARY_A.md，判词 H2。脚本 sha256 166d1ddffae04a13f04f0661d2341cc34c167f9a223c40cc1aff9daa6af98da8，报告 sha256 14fe2b1742d9715b3ffc40a48bffbf1539a321df8415d5fb27ccca78cf5ad762。
- 免费执行卡 1948（R323G_CARD_B，同模型，申请 80 轮）：wait 报告 24 轮、4.65 分，无 OVERTIME；子代理最终报告写约 11 工具轮，并声明未执行卡面的 80 轮请求，认为该尾部指令与简明报告要求冲突。该异议如实记录，不改变其静态交付。交付 _r323g/cardB/evidence.py、result.txt、SUMMARY_B.md，判词 H1。脚本 sha256 90c91cd819c80fe0242f43e6142b677e2ee91e75edbe4052052e33566f3a8f60，报告 sha256 e1fc7b5771d4141156ae41121059f6a259740a26388071db205b4fb68724f26f。
- 主会话规则 D：_r323g/lead/verify.txt 42/42 PASS。所有卡产物 CR=0、反引号=0。

## 排除与仍缺证据

- 已排除：0x87cb98/0x87cb9c 的命名 initializer 写入链；0x7ed94c 派生槽的矛盾索引；0x5acbe0 作为 clear/reset/destructor 的解释。
- 仍缺：0x7d482c 上层触发入口仍未解析；0x595ce0 无 symbols.json 函数锚点，RandomMap 设施语义仅由 PE 字符串与 push 引用支持；运行期 0x5acbe0 调用参数与返回状态需 win-main 动态确认。
- 本轮未改门禁、FACT_INDEX 或任何四件套以外的状态；无孤儿取证进程。
