# R341 静态取证收口：CRT 版本全局读者闭包与 0x7cf77f 上游调用者

## 待回答的游戏代码问题与区分观察

问题一：CRT 入口写下的四个全局 0xb781c8、0xb781cc、0xb781d0、0xb781d4 是否真是 MSVC CRT 版本簿记，还是仍有未发现的读者把它们接回游戏状态。区分观察：只要出现任一解码读、取址、数据节指针或字符串引用，就应支持被消费状态；若四种编码形式全为零、仅有四条写，则支持只写 CRT 版本簿记。

问题二：R340 只给出 0x7cf79c 的静态前驱 0x7cf799 jne；本轮要问包含 0x7cf77f 至 0x7cf79b 的最小 ret 有界函数是否有独立调用者，以及 jne 是否静态可判方向。区分观察：若入口 0x7cf77f 有 e8 直接调用或地址指针，即为独立函数；若 ZF 来源静态为常值，则可判跳转方向；两者皆缺才保留不可判定。

## 基线与调度

语料 _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行，解析失败 0。PE ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476。

免费 HY4 执行卡 2113 实际 38 轮、17.85 分钟，报 OVERTIME（预算 8 分钟），交付 _r341/cardA/SUMMARY_A.md；免费 HY4 执行卡 2114 实际 9 轮、3.13 分钟，无 OVERTIME，交付 _r341/cardB/SUMMARY_B.md。两卡均申请 80 轮。MAX_SUBAGENTS=3，两卡并发未超限。主会话独立复算脚本 _r341/lead_recompute.py 输出 _r341/lead_recompute.txt，末尾 ALL_LEAD_ASSERTIONS_PASS。

## 可复算数字

四个全局在语料中地址列命中各 0，解码文本操作数命中各 1，原始字节列精确命中各 0；并集总行数 4，写 4，读 0，读写 0，取址 0，未知 0。四条写分别是 0x7cd83f 字节 8915d481b700 mov [0xb781d4],edx；0x7cd84d 字节 890dd081b700 mov [0xb781d0],ecx；0x7cd858 字节 890dcc81b700 mov [0xb781cc],ecx；0x7cd861 字节 a3c881b700 mov [0xb781c8],eax。

PE 全文件四个地址的小端 32 位序列各命中 1，全部在 .text 写指令内部，文件偏移依次为 0x3cd841、0x3cd84f、0x3cd85a、0x3cd862；按节统计 .rdata、.data、.rsrc、.detour 和头或覆盖区均为 0，ASCII 与 UTF16LE 文本命中均为 0。GetVersion 的 IAT 槽 0x7e1288 由 0x7cd835 的 ff1588127e00 调用，线性解码确认 0xb781d4 来自 edx 清零后取 ah（本轮 PC 上为 0），0xb781d0 来自 eax 低 8 位，0xb781cc 为低 16 位派生，0xb781c8 为 eax 右移 16 位。

包含 0x7cf77f 至 0x7cf79b 的最小 ret 有界函数入口是 0x7cf77f，结束于 0x7cf79b ret；前一地址 0x7cf77e 是 ret，顺序落入被阻断。0x7cf6d1 字节 e8a9000000 是语料中唯一以 0x7cf77f 为目标的 e8 直接调用，位于 ret 有界体 0x7cf6b1..0x7cf6e8，紧跟 0x7cf6ca 写 HeapCreate 句柄 0xb78b9c。进入 0x7cf77f 至 0x7cf79b 区间的 e9、eb、7x、0f8x 控制流边 0 条，0x7cf77f、0x7cf780、0x7cf799、0x7cf79c 的 PE 全文件 LE 地址指针各 0。0x7cf792 字节 85c0 test eax,eax 是 0x7cf799 jne 最近的影响 ZF 指令，eax 来自 0x7cf78c 对 IAT 0x7e1278（HeapAlloc）的间接调用，静态不能判定 ZF 常值。

负控：0xdeadbeef 的语料命中 0、PE LE 命中 0；0x401000 起始 16 字节 5356578bf1ba00400000e8f16000008d 不含目标地址；0xb78b94 对照为语料 16 行、写 4、读 12。0x7cf799 字节 7501 与 0x7cf79b c3、0x7cf6d1 e8a9000000 均已逐字节复算。

## 裁定与未决项

问题一裁定 H2：四个全局是 GetVersion 结果拆分产生的只写 CRT 版本簿记，不应作为游戏状态。问题二裁定 H1：0x7cf77f 是有直接调用者的独立函数；jne 方向静态不可判定，需 win-main 动态证据确定 HeapAlloc 返回值语义。R340 的“reset 只有同体内边、外部可达未决”本轮被 0x7cf6d1 直接调用改写：外部可达链为 CRT 入口 0x7cd80f 到 0x7cd868 调用 0x7cf6b1，再到 0x7cf6d1 调用 0x7cf77f，0x7cf79c 是否进入仍取决于运行时 ZF。

未启动 gamemd.exe，未做动态推断，未整段 detail 反汇编，未改门禁或 FACT_INDEX，无孤儿进程。
