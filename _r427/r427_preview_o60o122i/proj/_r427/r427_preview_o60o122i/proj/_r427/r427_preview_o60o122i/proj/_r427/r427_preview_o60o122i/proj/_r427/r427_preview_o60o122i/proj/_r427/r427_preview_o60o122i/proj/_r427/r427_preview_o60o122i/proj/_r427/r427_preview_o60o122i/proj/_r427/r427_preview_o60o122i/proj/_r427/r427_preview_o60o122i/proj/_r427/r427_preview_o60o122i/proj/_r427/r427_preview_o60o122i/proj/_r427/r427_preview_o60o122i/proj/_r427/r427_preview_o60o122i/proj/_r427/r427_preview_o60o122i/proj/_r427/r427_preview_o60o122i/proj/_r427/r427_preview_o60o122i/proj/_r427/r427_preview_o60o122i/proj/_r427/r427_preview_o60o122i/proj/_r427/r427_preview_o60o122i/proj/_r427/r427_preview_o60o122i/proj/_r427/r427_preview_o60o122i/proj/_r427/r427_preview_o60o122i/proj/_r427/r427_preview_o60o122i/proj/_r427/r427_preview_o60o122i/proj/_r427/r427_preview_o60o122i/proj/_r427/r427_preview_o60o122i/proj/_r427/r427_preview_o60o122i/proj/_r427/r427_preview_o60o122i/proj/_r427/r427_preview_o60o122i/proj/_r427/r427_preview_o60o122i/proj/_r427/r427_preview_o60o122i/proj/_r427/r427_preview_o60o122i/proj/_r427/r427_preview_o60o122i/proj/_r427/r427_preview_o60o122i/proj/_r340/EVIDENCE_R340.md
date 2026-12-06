# R340 静态取证收口：CRT 入口 0x7cd80f 与 reset/dec2 入口闭包

## 问题与区分观察

问题一：0x7cd80f 是否只是普通 ret 有界函数入口，还是存在决定性静态引用；0x7cd83f 到 0x7cd868 的写入序列属于哪条初始化链。

问题二：reset 0x7cf79c 与 dec2 0x7d02be 是表驱动入口、同体内部状态分支，还是静态不可区分。

区分观察：若目标 VA 或 RVA 作为指针出现在 PE 中，支持静态入口/表引用；若只有同体 jcc 到达而无指针，支持内部状态分支；若两类都缺，才保留静态不可区分。对 0x7cd80f，加载器入口 RVA 是决定性证据；对 0x7cf79c/0x7d02be，只有 0x7cf799 jcc 一条边或无显式边。

## 基线与工具

- insn.tsv sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1,392,706 行，解析失败 0。
- gamemd.exe sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，大小 4,825,360 字节。
- 两张免费 HY4 执行卡：任务 2109 实际 17 轮，交付 _r340/cardA/SUMMARY_A.md；任务 2110 实际 7 轮，交付 _r340/cardB/SUMMARY_B.md；均无 OVERTIME。跨家族审计卡 2111 使用 deepseek-v4.1-flash，实际 21 轮，标记 OVERTIME 13.95 对 8.0 分钟，已按规则 D 由主会话复算后采信修正项。
- 主会话复算脚本：_r340/lead_recompute.py，输出 _r340/lead_recompute.txt，末尾 ALL_LEAD_ASSERTIONS_PASS。

## 可复算数字

- 地址列命中：0x7cd80f=1（1365157 行，55 push ebp），0x7cd83f=1（1365173 行，mov [0xb781d4],edx），0x7cd868=1（1365183 行，call 0x7cf6b1），0x7cf79c=1（1368081 行，and [0xb78b90],0），0x7d02be=1（1369038 行，mov eax,[0xb78b90]）。这些是定义行；操作数引用另计。
- 解码文本操作数命中：0x7cd80f=0，0x7cd83f=0，0x7cd868=0，0x7cf79c=1（0x7cf799 jne），0x7d02be=0。
- 全语料目标分支：指向 0x7cf79c 的显式控制流边 1 条，即 0x7cf799 字节 75 01 jne 0x7cf79c；0x7cf79b 是 c3 ret。指向 0x7d02be 的边 0 条；其前字节 0x7d02bd 是 c3 ret。以 e8 rel32 直接调用 0x7cd80f/0x7cd868 的边各 0 条。
- PE 全文件 LE 32 位绝对 VA 出现：0x7cd80f=0，0x7cd83f=0，0x7cd868=0，0x7cf79c=0，0x7d02be=0。RVA 出现：0x3cd80f=1（PE 头偏移 0x78，AddressOfEntryPoint），0x3cd83f=0，0x3cd868=0，0x3cf79c=0，0x3d02be=0。
- 原始锚点：0x7cd80e 起 c3 55 8b ec；0x7cf799 起 75 01；0x7d02bd 起 c3；0x7cf6c2 起 ff 15 98 12 7e 00；0x7cf6ca 起 a3 9c 8b b7 00；0x401000 起 16 字节为 53 56 57 8b f1 ba 00 40 00 00 e8 f1 60 00 00 8d。
- 全局 0xb78b94 的写仅 0x7cf7a3 一处（83 25 94 8b b7 00 00 and [0xb78b94],0），0x7cf7bd 的 a1 94 8b b7 00 是读取；统计 W=1，R=15。卡 B 正文中的 WRITE_B78B94 标注据此更正。

## 结论与修正

- 0x7cd80f 改判 H1：它是 gamemd.exe 的 AddressOfEntryPoint，RVA 0x3cd80f 加 ImageBase 0x400000 得 VA 0x7cd80f；入口原始字节 55 8b ec 6a ff ...，随后 push 0x7f9798、push 0x7cc1d4、SEH 安装和 GetVersion/GetCommandLineA/GetStartupInfoA 的 IAT 调用，属于 MSVC CRT 启动函数。卡 A 的 H3 与“全文件 LE 常量 0”结论被这项 PE 头证据否定；其按 16 字节块边界直接反汇编产生的若干伪指令也不采用，以语料逐行解码和单点反汇编为准。
- 0x7cd83f 到 0x7cd868：0x7cd835 call [0x7e1288] 后，edx/al 与 eax/ah 被拆成 0xb781d4、0xb781d0、0xb781cc、0xb781c8 四个全局字节量，0x7cd866 push 1 后 0x7cd868 call 0x7cf6b1（HeapCreate 包装）。0x7cd80f 作为 CRT 入口进入了这条启动初始化链，但零 e8 直接调用和零地址表常量说明该函数不是被普通代码 call 的，而是由加载器入口调度。
- 0x7cf79c 保持 H2：唯一静态显式前驱是同体 0x7cf799 jne；它跳过 0x7cf79b ret 后清零 0xb78b90/0xb78b94/0xb78b84 并设 0xb78b8c。该区间 0x7cf77f..0x7cf79b 自身未发现上游调用者，因此 H2 只描述区间内边，不证明外部可达路径。
- 0x7d02be 保持零显式前驱：语料全节线性覆盖，无 e8/e9/eb/7x/0f8x 边指向该地址，绝对 VA 与 RVA 指针均 0；前一条为 0x7d02bd ret。它是独立函数体入口，但静态语料不能给出调用者，动态寄存器间接调用或运行时指针仍需 win-main 证据。
- 表驱动入口解释对四个非入口目标均无 PE 静态指针支持；动态解释不可由此静态语料排除。

## 未决项与下一轮

- 追踪 0x7cf77f..0x7cf79b 区间和 0x7cf79c 的上游可达路径，区分 0x7cf799 是否实际跳转。
- 追踪 0x7d02be 的寄存器间接调用落点，静态语料无法给出调用者。
- 核验 0xb781c8/0xb781cc/0xb781d0/0xb781d4 四个启动期全局值的后续读取点，确定它们是否是 CRT 版本字段还是游戏状态。

未启动 gamemd.exe，未做动态推断，未整段 detail 反汇编，未改门禁或 FACT_INDEX，无孤儿进程。
