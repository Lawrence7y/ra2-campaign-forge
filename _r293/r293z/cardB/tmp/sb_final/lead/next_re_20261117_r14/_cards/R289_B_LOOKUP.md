# R289-B-LOOKUP：0x7514d0 查找函数语义与 0x669xxx 对象的类型归属

## 目标

0x669a3f 处 call 0x7514d0 的返回值被写进 [esi+0x21c]，需要判定这个返回值的类型（索引、指针、还是句柄），以及 0x7514d0 查的是什么表。

## 环境

- 工作目录 /home/t628/projects/ra2-campaign-forge，文件 ra2bench/gamemd.exe（ImageBase 0x400000）
- python3 + capstone + pefile；可复用 _r287b/lib.py 的 rd/dis/r2o/sec_of
- 指令语料 _r281_lead/insn.tsv（四列 TSV：地址 字节 助记符 操作数；地址 8 位十六进制无 0x 前缀）
- 内存红线：禁止对整段 .text 开 detail=True；流式读 TSV 或分块；脚本带 timeout

## 必须完成的取证

1. 0x7514d0 全体反汇编到第一个 ret，逐条给出地址与字节。说明：返回值来源在哪条指令；循环上界从哪个全局读；无命中时返回什么。
2. 该函数读的三个全局（0xb1d37c、0xb1d384、0xb1d388）的全部写站点：地址、助记符、操作数、以及所在函数大致范围。说明这些全局是「元素数组指针」「计数」「已初始化标志」中的哪一种，依据是什么。
3. 该函数调用的两个子函数（0x405170 与 0x7c8d20）各自体内前 25 条，说明 0x7c8d20 是比较函数还是比较加某种修饰（提示：体内有 sub al,0x41 / cmp al,0x1a / and cl,0x20 的 ASCII 折叠形态）。
4. 0x669a3f 的上下文：从 0x6699c0 起反汇编 0x60 字节，说明 0x528a10 的实参里 0x83a9a4 ChronoInSound / 0x83a994 ChronoOutSound / 0x83a980 BombTickingSound 三个串分别对应哪一次调用，以及 ecx 装的是什么对象。
5. 该对象（0x669xxx 所在函数体的 this）是什么类：在该函数体内找写 vtable 的 mov dword ptr [reg], 0x7exxxx 形态，列出全部这类写入的地址与常数值，再用 RTTI（vptr-4 取 COL，COL+0xc 取 TD，TD+8 取名）把每个常量翻成类名。
6. 反控：确认 0x7514d0 的 162 个直接调用点里，有多少处的返回值被当作内存基址使用（形如 mov reg,[ret] 后接 [reg+...]），有多少处被直接比较或存入整数字段。给出计数与至少 8 个样例地址。

## 交付

脚本写 _r289/cardB2.py，输出写 _r289/cardB2.txt，回复里给结论表：问题 / 地址 / 字节 / 判定。不确定就写不确定，不要编。
