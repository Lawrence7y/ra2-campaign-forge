# R340 静态取证卡 A：0x7cd80f 全零静态引用与 0x7cd868/0x7cd83f 初始化链归属

申请 80 轮。仅做 t628 本机静态取证，禁止启动 gamemd，禁止动态推断，禁止整段 .text detail 反汇编（全段用 disasm_lite 或 64KB 分块流式，命中后仅单点 detail），禁止修改四件套、门禁、FACT_INDEX。

问题：R339 审计指出 0x7cd80f 在 lite 语料中零静态引用，且 0x7cd83f 附近对全局值是写不是读。本轮问：0x7cd80f 究竟是独立函数入口、数据地址，还是被错标的地址；0x7cd83f 到 0x7cd868 的写入序列属于哪条初始化链，能否从直接调用者、 immediate 地址表、函数边界三类证据中选定解释。区分观察：如果 0x7cd80f 是 ret 有界函数入口且存在以 0x7cd80f 为目标的直接 call、或它的地址作为 32 位立即数出现在数据段，则否定零引用并指向正常构造或注册链；如果既无直接 call 也无地址常量，但在调用 0x7cd868 的函数体内有间接调用来自对象虚表槽，则支持 vt 表驱动的初始化解释；如果三类都缺，必须明确静态不可区分，并列出缺失的证据类型，不得推定。

一次命令交付：用 Python 脚本一次输出下列全部证据，禁止拆多次单点探测。
1 读 /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv 与 PE ra2bench/gamemd.exe，报告二者 sha256、insn.tsv 物理行数与解析失败数；报告 .text 的 VA/raw 大小。
2 在语料中全量检索 0x7cd80f、0x7cd810、0x7cd83f、0x7cd868，给每条 insn.tsv 行号、地址、原始字节、解码文本、读写方向；若 0x7cd80f 零命中必须明确写 0 并说明搜索覆盖地址与文本两种表示。
3 对 0x7cd800..0x7cd890 每 16 字节输出 raw bytes 与 capstone 单点反汇编，标出 ret、push、call 与写入 0xb78b9c 或 0xb78b98 的指令；给出包含 0x7cd80f 的最小 ret 有界函数区间和入口候选，解释为什么 0x7cd80f 不是或是一个入口。
4 全语料扫描所有 e8 rel32 直接 call 到 0x7cd80f、0x7cd83f、0x7cd868；对命中者给 call 地址、字节、目标、所在 ret 有界调用者、调用前后各 12 行解码；若某目标零 call 明确报告。
5 在 PE 全文件按 little endian 扫描 32 位立即数 0x7cd80f/0x7cd868，给文件偏移、所在节、附近 32 字节；在 insn.tsv 检索以这些常数为操作数的 lea/mov/push 指令；区分真实表项与偶发字节。
6 正负控：正控给出 0x7cf6ca 写 0xb78b9c 与 0x7cf6c2 HeapCreate call 的原始字节精确解码；负控检查 0x401000 起始 16 字节不含目标地址；每个统计数必须有语料或 PE 中可复算的对应。
7 最终正文写入 /home/t628/projects/ra2-campaign-forge/_r340/cardA/SUMMARY_A.md，全文不得有反引号，结尾给可复算命令摘要、语料与 PE sha256、命中数、结论 H1/H2/H3、仍未排除解释。只在最终回复中给报告路径、关键地址、结论和未决项，不要分散输出。
