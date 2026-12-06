# R342 静态取证收口：HeapCreate 包装器唯一调用链与 CRT 启动定性

## 待回答的游戏代码问题与区分观察

问题：0x7cf6b1 这个 HeapCreate 包装器是否只有 CRT 入口 0x7cd868 一条静态调用链，还是存在第二条能接到对象初始化或游戏状态的入口。区分观察：若全语料 E8 直接边、操作数 token 与 PE 绝对指针三种编码都只指向 0x7cd868，且调用体内无 vtable 字面量或对象风格字段写，则 H1 成立；任一额外入口或对象写都会把结论推向 H2；编码或边界不足才保留 H3。

## 基线与调度

语料 _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行，解析失败 0。PE ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，ImageBase 0x400000。

开局 CR：R14 1081，台账 337，LEAD_LOCK 137，看板 256 行 CR 0，归档 CR 2952，MAX_SUBAGENTS=4。免费 HY4 执行卡 2116（任务 A，调用方全量普查）实际 11 轮；免费 HY4 执行卡 2117（任务 B，独立解释检验）实际 16 轮，均申请 80 轮、无 OVERTIME，分别交付 _r342/cardA/SUMMARY_A.md 与 _r342/cardB/SUMMARY_B.md。deepseek 跨家族审计卡 2118 实际 50 轮、7.42 分钟、无 OVERTIME，交付 _r342/audit/audit_out.txt。主会话独立复算脚本 _r342/lead_recompute.py 输出 _r342/lead_recompute.txt，末尾 ALL_LEAD_ASSERTIONS_PASS=True；规则 D 审计复算 ALL_AUDIT_RECOMPUTE_ASSERTIONS_PASS=True。

## 可复算数字

全语料中到 0x7cf6b1 的 E8 直接调用恰好 1 条：0x7cd868 字节 e8441e0000，rel32 0x1e44（7748），操作数 0x7cf6b1。E9、EB 到该地址 0 条；操作数 token 7cf6b1 命中 1，007cf6b1 命中 0。PE 全文件小端 dword b1f60700 命中 0；伪目标 b2f60700 与 b0f60700 也各 0。

调用者体由 ret 0x7cd80e 与 ret 0x7cd90b 界定，指令范围 0x7cd80f..0x7cd90b，共 81 条指令，13 条直接 E8/E9 边，其中到 0x7cf6b1 的边 1 条。包装器体 0x7cf6b1..0x7cf6e8，17 条指令，ret 0x7cf6e8，唯一 E8 是 0x7cf6d1 字节 e8a9000000，rel32 0xa9（169），目标 0x7cf77f；另有两条 IAT 间接调用 0x7e1298 与 0x7e1190。分配器体 0x7cf77f..0x7cf79b 有 0x7e1278 的 HeapAlloc 间接调用，0x7cf799 为 jne 7501，0x7cf79b 为 ret c3。

PE 导入解析得到 0x7e1190 KERNEL32.dll HeapDestroy、0x7e1240 GetModuleHandleA、0x7e1264 GetStartupInfoA、0x7e1278 HeapAlloc、0x7e1280 GetCommandLineA、0x7e1288 GetVersion、0x7e1298 HeapCreate。调用者体 12 个内存写操作数全是栈局部或绝对全局标量；包装器体无 vtable 字面量写、无对象风格字段写、无非栈寄存器解引用。

PE 字节锚点：0x7cd868 文件偏移 0x3cd868 为 e8441e00005985c075086a1ce8c30000；0x7cf6b1 文件偏移 0x3cf6b1 为 33c06a003944240868001000000f94c0；0x7cf6d1 文件偏移 0x3cf6d1 为 e8a900000085c0750fff359c8bb700ff；0x7cf77f 文件偏移 0x3cf77f 为 68400100006a00ff359c8bb700ff1578。四个地址 TSV 行唯一，伪地址 0x7cd869、0x7cf6b2、0x7cf6d2、0x7cf780 精确行均为 0。

## 正反控与裁定

正控：双哈希一致，1392706 行解析失败 0；唯一 E8 边目标由 addr+5+signed rel32 复算一致；调用者与包装器各字节锚点与 TSV 行一致；分配器体含 0x7cf799 jne 与 0x7cf79b ret。负控：PE 目标绝对指针为 0，伪目标指针为 0，伪地址精确行为 0，vtable 字面量模式为 0。

裁定 H1：0x7cf6b1 的唯一静态入口是 CRT 启动体 0x7cd80f..0x7cd90b 内的 0x7cd868；其自身体再经 0x7cf6d1 调用 0x7cf77f，IAT 解析全部落在 KERNEL32 堆/进程 API，未发现第二初始化链或对象状态角色。静态结论不推断运行时执行顺序；0x7cf799 jne 是否进入 0x7cf79c 仍需 win-main 动态 ZF 证据。

未启动 gamemd.exe，未整段 detail 反汇编，未做动态推断，未改门禁或 FACT_INDEX，无孤儿进程。
