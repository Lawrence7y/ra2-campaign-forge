# R339 静态取证卡 A：0xb78b9c HeapCreate 句柄归属与插入入口 0x7cfb13/0x7cfbdf 的上游调用者

申请 80 轮。仅做 t628 本机静态取证，禁止启动 gamemd，禁止动态推断，禁止整段 .text detail 反汇编（全段用 disasm_lite 或 64KB 分块流式，命中后仅单点 detail），禁止修改四件套、门禁、FACT_INDEX。

问题：R338 已证 0x7cfe92 处 VirtualAlloc(0,0x100000,0x2000,4) 与 0x7cfe78 HeapAlloc 的结果分别写入记录 +0xc/+0x10，0x7cfe44 的 KERNEL32.HeapReAlloc 写回 0xb78b98；计数 0xb78b94 有四个写者，插入侧入口 0x7cfb13/0x7cfbdf 尚缺上游。本轮问：哪个对象或构造路径建立 0xb78b9c 的 HeapCreate 句柄，谁直接调用插入入口 0x7cfb13 与 0x7cfbdf？哪项观察区分候选解释：若某个 ret 有界函数把 HeapCreate 返回值直接写入 0xb78b9c，且该函数被某个引入全局对象的初始化路径调用，并存在到 0x7cfb13/0x7cfbdf 的直接 call 链，则支持单一拥有者构造解释；若 0xb78b9c 有多个不同写者或零个 HeapCreate 直写，或插入入口只有间接/表调用而无直接调用者，则否定单拥有者解释，需报告零值与可能的间接路径。

一次命令交付：用 Python 脚本一次输出下列全部证据，禁止拆多次单点探测。
1 读 /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv，报告 sha256、物理行数、解析失败数；读 PE ra2bench/gamemd.exe，报告 sha256、.text VA/raw 与导入表中 HeapCreate/CreateHeap 的 dll 与 thunk 地址。
2 在语料中全量检索对 0xb78b9c 的读写引用，逐条给 insn.tsv 行号、地址、原始字节、解码文本、读写方向；特别标注 HeapCreate 调用返回值 eax 到 0xb78b9c 的写入。统计引用总数与写者集合。
3 定位所有 HeapCreate/CreateHeap 的直接 call 指令（解码文本含 call 且目标为导入 thunk 或 IAT 槽），给 call 地址、字节、目标 thunk、所在 ret 有界函数首末地址；逐输出调用后 16 行解码，看返回值是否写入 0xb78b9c。
4 全语料扫描直接 call 到 0x7cfb13 与 0x7cfbdf（含两条 previous-byte 边界 0x7cfb12/0x7cfbde 的排除核对），给每条 call 地址、字节、目标、所在 ret 有界调用者、调用前后各 12 行解码；若某入口零直接 call，明确报零并列出指向其所在体的间接 call 或表项，不得推定为未使用。
5 正负控：正控给出 0x7cfe92 调用点原始字节与 0xb78b9c 写入点原始字节精确解码；负控检查 0x401000 起始 16 字节不含相关写者；原始字节编码出现次数与解码引用数逐条对账。
6 最终正文写入 /home/t628/projects/ra2-campaign-forge/_r339/cardA/SUMMARY_A.md，全文不得有反引号，结尾给可复算命令摘要、语料与 PE sha256、命中数、结论 H1/H2/H3、仍未排除解释。只在最终回复中给报告路径、关键地址、结论和未决项，不要分散输出。
