# R340 静态取证卡 B：0x7cf79c reset 与 0x7d02be dec2 的间接入口闭包

申请 80 轮。仅做 t628 本机静态取证，禁止启动 gamemd，禁止动态推断，禁止整段 .text detail 反汇编（全段用 disasm_lite 或 64KB 分块流式，命中后仅单点 detail），禁止修改四件套、门禁、FACT_INDEX。

问题：R339 已证 reset 0x7cf79c 与 dec2 0x7d02be 在 lite 语料中零 e8 rel32 直接调用，reset 仅由 0x7cf799 jne 静态到达。本轮问：这两个地址是否可作为间接调用目标出现在 vt 表或函数指针表中，是否通过 0x7cf799 之外的 jmp/jcc 可达；哪项观察区分候选解释：若 0x7cf79c 或 0x7d02be 的 32 位地址作为立即数写入数据节，且写入点处于对象初始化或虚表赋值附近，则支持表驱动入口解释；若仅同函数内 jcc/jmp 到达而无表项，则支持内部状态分支解释；若两者皆无，必须记为静态不可区分，并列出仍需动态证据的字段。

一次命令交付：用 Python 脚本一次输出下列全部证据，禁止拆多次单点探测。
1 读 /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv 与 PE ra2bench/gamemd.exe，报告二者 sha256、insn.tsv 物理行数与解析失败数；报告 .text 的 VA/raw 大小。
2 在语料中全量检索对 0x7cf79c 与 0x7d02be 的引用，分别按 e8 rel32 call、e9/eb jmp、7x jcc、lea 取址、mov 立即数写入、其他类别分类；每类给 insn.tsv 行号、地址、字节、解码文本；明确 0x7cf79b/0x7d02bd 是 ret 前一字节而非入口。
3 全语料按目标地址解析所有 rel32 call/jmp/jcc，报告共有多少条可达 0x7cf79c 或 0x7d02be；对每条给调用者所在 ret 有界函数区间、调用前 16 行与后 16 行解码。
4 对 0x7cf780..0x7cf7f0 与 0x7d02a0..0x7d02e0 每 16 字节输出 raw bytes 与 capstone 单点反汇编，标出所有 ret、jcc 与写 0xb78b94/count 的指令；说明 0x7cf799 jne 是否是唯一静态前驱，以及 0x7d02be 的前驱序列是什么。
5 在 PE 全文件按 little endian 扫描 32 位立即数 0x7cf79c/0x7d02be，给文件偏移、所在节、附近 32 字节；在语料检索对应 lea/mov/push 取址指令，区分真实表项与偶发字节；若零命中明确写 0。
6 对 0x7cf79c 与 0x7d02be 各输出 32 字节原始序列作为反汇编起点锚点，并比较二者是否均以前推 ret 字节紧邻；正负控：正控给出 0x7cf799 jne 字节与 0x7cf79c 指令的连续解码；负控检查 0x401000 起始 16 字节不含目标地址。
7 最终正文写入 /home/t628/projects/ra2-campaign-forge/_r340/cardB/SUMMARY_B.md，全文不得有反引号，结尾给可复算命令摘要、语料与 PE sha256、命中数、结论 H1/H2/H3、仍未排除解释。只在最终回复中给报告路径、关键地址、结论和未决项，不要分散输出。
