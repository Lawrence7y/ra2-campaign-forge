# R336 静态取证卡 A：HeapAlloc 返回值 0xb78b98 的使用者

申请 80 轮。仅做 t628 本机静态取证，禁止启动 gamemd、禁止动态推断、禁止整段 .text detail 反汇编（全段用 disasm_lite 或 64KB 分块，命中后单点 detail），禁止修改四件套/门禁/FACT_INDEX。

问题：0x7cf77f 窄封装分配出的 0xb78b98（R335 已证指向 KERNEL32.dll HeapAlloc，IAT 0x7e1278，strict 体 0x7cf77f..0x7cf78f）返回后究竟被谁使用？哪项观察可区分候选解释：若 EAX 返回值在紧邻调用者中被保存到 0xb78b9c 或对象字段，支持“该全局槽是本次分配结果”；若只有独立写入 0xb78b9c、EAX 被忽略或用于别处，则否定该解释；若存在读取 0xb78b98/0xb78b9c 的字段偏移 [reg+disp]，给出具体偏移与调用者函数边界。

一次命令交付：用 Python pefile+capstone 脚本一次输出：(1) 对 0x7cf77f 及 upstream 调用者做 disasm_lite 回溯或全 .text disasm_lite 扫描，枚举所有 call 0x7cf77f 的调用点，给每个调用点前后至少 12 条解码指令包含地址、字节、助记符、操作数、返回边界；(2) 对每个调用者定位 EAX 到 0xb78b98/0xb78b9c 或其他寄存器/字段的移动，列指令地址+原始字节；(3) 静态全 .text disasm_lite 扫所有引用 0xb78b98 与 0xb78b9c 的位置，并对命中地址单点 detail 输出上下 8 条；(4) PE 导入和 IAT 原始字节只做必要补证；(5) 正反控：正控输出已知的 0x7cf78c call HeapAlloc 字节，负控检查随机地址 0x401000 不出现引用；(6) 最终正文写入 /home/t628/projects/ra2-campaign-forge/_r336/CARD_A_HEAP_USER.md，全文不得有反引号，结尾给可复算命令摘要、语料 sha256、命中数、结论和仍未排除解释。

 dividends: 交付时只给最终报告路径、关键命中地址、结论和未决项；不要分散-file输出。
