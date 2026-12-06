# R339 静态取证证据：HeapCreate 句柄唯一写者与重置/二次减量路径

日期：2026-12-05。范围：t628 本机静态取证，未启动 gamemd.exe，未做动态推断，未改门禁或 FACT_INDEX。

## 问题与区分观察

Q1：0xb78b9c 的 HeapCreate 句柄由哪个函数建立，插入入口 0x7cfb13/0x7cfbdf 的上游是谁？区分观察：若 0xb78b9c 有单一写者且该写者紧接 HeapCreate IAT 调用，则支持单一持有者；若出现多个写者或缺 HeapCreate 直写，则否定。

Q2：reset 0x7cf79c 与 dec2 0x7d02be 的直接/间接调用者是谁，0xc4 位图是否是独立于 0x14 记录数组的二级索引？区分观察：若 0xc4 指令的基址来自记录 +0x10、索引来自页号且上界为 0x20/0x3f，与 0xb78b94/0xb78b98 不同源，则支持二级索引；若同基址同计数，则否定。

## 语料与工具

- PE：ra2bench/gamemd.exe，sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476；ImageBase 0x400000，.text VA 0x401000，raw 0x1000，raw size 0x3e0000，virtual size 0x3df38d。
- 解码语料：_r281_lead/insn.tsv，sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，物理行 1392706，解析失败 0。
- 主会话规则 D 独立复算：_r339/lead_recompute.py 与 _r339/lead_recompute.txt，28/28 PASS，CR 0，无反引号。
- 免费 HY4 执行卡 A：任务 2105，35 轮（申请 80），无 OVERTIME，交付 _r339/cardA/SUMMARY_A.md。
- 免费 HY4 执行卡 B：任务 2106，17 轮（申请 80），无 OVERTIME，交付 _r339/cardB/SUMMARY_B.md。
- 跨家族只读审计卡：任务 2107，25 轮（上限 65），OVERTIME 实测 11.55 分 对 预算 8.0 分，报告被 harness 在第 27 项截断；未写文件。审计结论全部由主会话脚本复算，不直接采信。
- MAX_SUBAGENTS=4（1841 至 1538 MB 区间），并发 3 卡（2 执行 + 1 审计），未超上限。无整段 .text detail 反汇编，无孤儿进程。

## Q1：0xb78b9c 唯一写者与插入入口

语料中 0xb78b9c 共 17 条引用：16 条 push dword ptr [0xb78b9c]，唯一写者 0x7cf6ca 字节 a39c8bb700 解码 mov dword ptr [0xb78b9c], eax。该写 preceded by 0x7cf6c8 85c0 test eax,eax，HeapCreate 直调在 0x7cf6c2 字节 ff1598127e00，目标 IAT 0x7e1298 = KERNEL32.dll.HeapCreate；CreateHeap 导入零命中。写者所在 ret 有界函数 0x7cf6b1..0x7cf6e8，唯一直接调用者 0x7cd868 字节 e8441e0000。

插入入口 0x7cfb13 有 3 个直接调用者：0x7c9484（e88a660000）、0x7d0fb6（e858ebffff）、0x7d33ab（e863c7ffff）。0x7cfbdf 零直接调用，位于 0x7cfb13 同一 ret 有界体内，由 0x7cfbdd 条件跳转落入，非独立入口；计算得到的目标不可由线性语料排除。边界 0x7cfb12 为 c3 ret，0x7cfbde 不在指令边界。

裁定：单一写者 + HeapCreate 直存 + 0x7cfb13 三条直调链成立，H1 写侧成立。原始字节与解码行数对账：ff359c8bb700 16/16，a39c8bb700 1/1。

审计更正：卡 A 把 0x7cd868 所在函数描述为读版本全局，实测 0x7cd83f/0x7cd84d/0x7cd858/0x7cd861 全是 mov 写入 0xb781d4/0xb781d0/0xb781cc/0xb781c8，零读。该函数先 0x7cd835 call dword ptr [0x7e1288]（GetVersionEx 类 API），写四个版本全局，再调用 0x7cf6b1。0x7cd80f 入口在语料中零 call、零 jmp、零 LE32，在 PE 全部段零 LE32，零静态引用；故 0x7cd868 属全局初始化路径不能静态证明，H1 的初始化叙事降级为保留项，不作事实项登记。

## Q2：reset/dec2 调用者与 0xc4 位图

ret 有界函数 0x7cf79c..0x7cf7bc（7 行）：写者 0x7cf7a3 字节 8325948bb70000 解码 and dword ptr [0xb78b94], 0，前驱 0x7cf79b 为 c3 ret。函数 0x7d02be..0x7d038e（53 行）：写者 0x7d0381 字节 ff0d948bb700 解码 dec dword ptr [0xb78b94]，前驱 0x7d02bd 为 c3 ret。卡 B 原正控把 0x7cf7a3 的字节误写为 ff05948bb700，实测该编码属于 0x7cfebc 的 inc；执行卡正文已按语料实际字节更正，主会话复算确认。

直接 call 扫描：到 0x7cf79c 与 0x7d02be 的 rel32 直接调用均为 0。0x7cf799 字节 7501 解码 jne 0x7cf79c，是语料中唯一到 reset 入口的转移；两入口的 LE32 立即数 9cf77c00/be027d00 均零命中，无虚表写入证据。零直调不等于未使用，间接或跨模块路径本轮不可排除。

0xc4 位移指令：0x7cf7e7..0x7cfb12 内 4 条（0x7cf881、0x7cf93f、0x7cf9f7、0x7cfa64），0x7d02be..0x7d038e 内 1 条（0x7d030b），共 5 条。全部以当前记录 +0x10 处取值为基址，索引 esi 或 ecx（来自全局页字段 0xb78b88 或参数二减记录 +0xc 右移 0xf 得到的页号），位号上界由 0x20/0x3f 夹逼。0xb78b94/0xb78b98 只出现在 0x14 步长移除循环（0x7cfab2..0x7cfad6、0x7d0355..0x7d0379），不出现在 0xc4 指令处。故 0xc4 是与 0x14 步长记录数组不同的页级二级索引位图，H1 结构部分成立；多直接调用者前提不成立，H3 调用途径未决。

## 正反控与字节对账

正控：0x7cfe92 ff1594127e00 call dword ptr [0x7e1294]（VirtualAlloc IAT）；0x7cf6ca a39c8bb700 mov [0xb78b9c],eax；0x7cf6c2 ff1598127e00 HeapCreate IAT call；0x7cf7a3 8325948bb70000 and [0xb78b94],0；0x7d0381 ff0d948bb700 dec [0xb78b94]。

负控：PE .text 首 16 字节 4d5a90000300000004000000ffff0000（文件偏移 0x1000 为 MZ 头），不含任何写者编码；语料 0x401000 起 16 行解码为 push ebx/push esi/push edi 等常规序言，不含相关写者。注意卡 B 正文把 5356578bf1ba00400000e8f16000008d 标为 .text raw 起始，实为节内相对偏移 0 的解码字节，主会话按 PE 文件偏移口径复算并记录。

编码次数与解码行数：ff359c8bb700 16/16，a39c8bb700 1/1，8325948bb70000 1/1，ff05948bb700 1/1，ff0d948bb700 2/2。全部一致。主会话规则 D 总计 28/28 PASS。

## 未决与禁区

未决：0x7cd868 是否为真正的全局初始化入口（零静态引用）；有无计算间接调用抵达 0x7cfbdf；reset/dec2 的间接调用途径；0xc4 位图与 0x44 位图是否构成每页 64 位两半及 0x204 页级步长与 0x14 步长记录数组的关系。本轮未做门禁、FACT_INDEX、check_disc 或 F23/F35 改动，未启动 gamemd，未做动态推断。
