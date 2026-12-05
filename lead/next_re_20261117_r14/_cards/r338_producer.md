# R338 静态取证卡 A：0x14 记录数组 +0xc/+0x10 的生产路径

申请 80 轮。仅做 t628 本机静态取证，禁止启动 gamemd，禁止动态推断，禁止整段 .text detail 反汇编（全段用 disasm_lite 或 64KB 分块流式，命中后仅单点 detail），禁止修改四件套、门禁、FACT_INDEX。

问题：R337 已证 0xb78b98 是以 0x14 为步长的记录数组基址，字段 +0xc 与 +0x10 在释放路径中分别进入 VirtualFree 和 HeapFree；这两个字段由什么函数写入，是否真的来自 VirtualAlloc 保留区间和 HeapAlloc 分配结果？哪项观察区分候选解释：如果在同一个 ret 有界的写入者体内看到对 KERNEL32.dll VirtualAlloc（IAT 0x7e1294）或 HeapAlloc 的调用结果被保存，并在数条指令内写入某个记录的 [reg+0xc] 与 [reg+0x10]，支持“生产端建立地址区间”；如果全语料只看到字段被读取、无相应调用结果写入，或写入值来自普通参数，则否定该解释。

一次命令交付：用 Python 脚本一次输出下列全部证据，禁止拆多次单点探测。
1 读取 /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv，报告 sha256、物理行数、解析失败数；读取 PE ra2bench/gamemd.exe，报告 sha256、.text VA/raw，pfile 解析 IAT 0x7e1278、0x7e1294、0x7e1298、0x7e127c、0x7e1290 的 DLL 与函数名。
2 全语料 disasm 文本扫描所有对 0xb78b98、0xb78b94、0xb78b84、0xb78b90 的引用，给地址、字节、助记符、操作数、读写方向；同时单独扫描所有含 disp 0xc、0x10 且与 0x14 步长计算共存的指令，按函数边界聚类。
3 从 R337 已知函数 0x7cf7bd 写入侧向前追所有调用 0x7cf7bd 的直接调用点，并对每个调用点给前后至少 24 条解码行；若出现寄存器间接调用，则说明否有具体落点，不能臆测。
4 全语料扫描所有 call dword ptr [0x7e1294] 与 push 对 VirtualAlloc 参数建立相关的窗口，给地址、前后 16 行解码和直接字节；对疑似生产函数给 ret 有界体、逐指令解码、EAX 到记录字段的明确数据流。
5 正负控：正控给出 0x7cf7d5 原始字节 2b500c 与 0x7cf7f6 原始字节 8b4110 的精确解码；负控检查 0x401000 起始 16 字节不是相关指令；统计关键字节 2b500c、8b4110、ff1594127e00、a3988bb700 在 .text 原始字节中的次数，原始字节命中若有多解必须逐条解码排除。
6 最终正文写入 /home/t628/projects/ra2-campaign-forge/_r338/cardA/SUMMARY_A.md，全文不得有反引号，结尾给可复算命令摘要、语料与 PE sha256、命中数、结论 H1/H2/H3、仍未排除解释。只在最终回复中给报告路径、关键地址、结论和未决项，不要分散输出。
