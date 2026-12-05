# R339 跨家族只读审计卡：对两张静态执行结论的独立复算

角色 audit，轮次上限 65，只读。禁止启动 gamemd，禁止修改任何文件（包括 _r339 产物、四件套、门禁、FACT_INDEX），禁止整段 .text detail 反汇编。不得信任执行卡结论，必须独立从语料和 PE 复算。

审计对象：/home/t628/projects/ra2-campaign-forge/_r339/cardA/SUMMARY_A.md 与 /home/t628/projects/ra2-campaign-forge/_r339/cardB/SUMMARY_B.md。若执行报告尚未落盘，等待其出现后再审计，勿提前猜测结论。语料 /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv 与 PE ra2bench/gamemd.exe。

一次命令交付：用 Python 脚本一次输出下列全部证据，禁止拆多次单点探测。
1 报告两个 SUMMARY 文件、语料与 PE 的 sha256 与大小；给语料物理行数与解析失败数。
2 独立复算 A 卡：全量检索 0xb78b9c 引用并给总数与写者地址列表；独立定位 HeapCreate/CreateHeap 导入 call 及返回值写 0xb78b9c 的指令；独立扫描直接 call 0x7cfb13/0x7cfbdf 的条数、地址、字节与 ret 有界调用者。逐项对比 A 卡正文数字，标 PASS 或 FAIL。
3 独立复算 B 卡：独立扫描直接 call 0x7cf79c/0x7d02be 的条数、地址、字节；独立统计 0x7cf7e7..0x7cfb12 与 0x7d02be..0x7d038e 内 0xc4 位移指令数、索引上界常量与基址寄存器；逐项对比 B 卡正文数字，标 PASS 或 FAIL。
4 正反控：正控从 PE 原始字节解码 0x7cfe92/0x7cfe80/0x7cf7a3/0x7d0381 四处（以语料实际字节为准）；负控检查 0x401000 起始 16 字节与四写者编码不一致。指出执行卡中任何把 ret 前一字节误写为函数入口、把原始字节编码次数当作解码引用数、或从静态表项推断运行期派发的错误。
5 最终回复只给一张表：每复算项名称、执行卡声明值、审计实测值、PASS/FAIL、证据地址或行号；末尾给总 PASS/FAIL 计数与最严重的未决分歧。不写文件，不输出中间命令。
