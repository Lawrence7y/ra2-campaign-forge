# R291-B · MultiplayerGameMode 容器字节级 RTTI/虚表验证与字段 +0x28 消费者

## 待回答的问题（单一命题）
vtable 0x7eed20 是否确为 DynamicVectorClass<MultiplayerGameMode> 的主视图（而非基类视图或误读），其整张虚表有多少槽，元素类型 MultiplayerGameMode 的哪个字段是 +0x28，谁读写这个字段。

## 已实测起点（勿重扫 .text）
- 0x7eed20 前一字 0x7eed1c 应为 COL；COL[3] 指向 TypeDescriptor，name 为 .?AV?$DynamicVectorClass@PAVMultiplayerGameMode@@@@（主会话 R295 m16 已测，必须独立复算）。
- 0x5d5f30 比较 [eax+0x28] 与 ecx；0x5d5e10 回退 Items[0]。
- 同族对象 0x7ee370/0x7ee390 是 NodeNameType 的派生/基类双视图，注意不要混淆。
- 反控已知：0xa8b238 无 vptr 写入、push/lea 均 0。

## 必须交付（一次脚本跑完全部证据）
1. 从 gamemd.exe 读出 0x7eed1c 起 COL 五字段与 TypeDescriptor 全字段（地址、dword 值、解析出的 name ASCII），并明确该地址是主视图还是基类视图（依据 COL[4] 的 CHD 与 BCD 中基类数量）。
2. 从 0x7eed20 起输出虚表槽序列，直到遇到下一张表的 COL 边界或明显非代码地址；每槽给出地址、dword 值、在 insn.tsv 中是否存在以该值为入口的指令、该入口前 8 条指令反汇编。给出槽数的判定依据与反控（不能把下一张表的 COL 当成槽）。
3. 全语料扫描所有对 [reg+0x28] 形态的访问，按宿主函数聚类，筛出与 MultiplayerGameMode 容器元素相关的消费者（判据：宿主内有 0x7eed20 引用，或通过 0x5d5f30/0x5d5e10 调用链到达）。列出每个相关宿主的入口、字面量、读写方向与代表地址+字节。
4. 在 MultiplayerGameMode 类型自身的虚表/构造/析构代码中查找 +0x28 字段的初始化或写入，给出偏移是否来自 INI GameMode 整数的独立证据（例如 0x698430 后经 getter 触发的写入链），若静态证据不足则明确写「不足」并列出缺失证据形态。
5. 反控：0x7eed1f/0x7eed21 非对齐地址读取的 COL 解析必须失败；0x7ee390 的 name 必须是 VectorClass<PAUNodeNameType> 而非 MultiplayerGameMode；0x7eed20 直接作为 4 字节立即数的引用数必须大于 0（否则虚表无法被加载）。

## 输出与硬约束
- 报告写 _r291/B_REPORT.md，脚本 _r291/b_*.py，证据 _r291/b_*.txt；禁止反引号。
- 只读 _r281_lead/insn.tsv 与 gamemd.exe 字节窗口（合计 <=512 字节）；禁止整段 detail=True 与全段线性反汇编；脚本 300 秒内完成。
- 每条结论带 地址 + 原始字节 + 反汇编文本；末尾给 PASS/FAIL 计数。
