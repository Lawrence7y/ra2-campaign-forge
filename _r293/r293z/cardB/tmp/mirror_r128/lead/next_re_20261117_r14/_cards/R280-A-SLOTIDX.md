R280-A-SLOTIDX（执行卡 · t628 本机 · 80 轮配额 · 一次取证到位）

# 任务
回答一个问题：gamemd.exe 对象字段 [this+0x539c]（dword）存的是什么，取值域如何被约束。
这是 R279 待办①的一半。你的结论必须全部由你自己实测的字节/指令支撑，不要引用我给的数字作为结论。

# 二进制与工具
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
sha256 = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476  size = 4825360
.text VA=0x401000 vsize=0x3df38d；.rdata VA=0x7e1000 vsize=0x30074 raw=0x31000；ImageBase 非零，务必用 pefile 读 ImageBase 加上 VirtualAddress。
可用库：python3-pefile、python3-capstone、i686-w64-mingw32-objdump（二工具交叉）。
防 OOM：禁止对整段 .text 一次性 detail 反汇编；必须 64KB 分块流式迭代、每块用完 del 释放，命中地址再单独 detail。skipdata=True 时 .byte 伪指令没有 operands，取值前先判 i.id!=0 或 mnemonic!='.byte'，否则 capstone 抛 CS_ERR_SKIPDATA。

# 待核主张（逐条给 PASS/CONFIRMED 或 FAIL/REFUTED，并附你自己测出的数字）
C1. [reg+0x539c] 形态的站点（base 寄存器非零、index 为 0、disp 恰 0x539c）在 .text 共 45 处；
    其中写内存（mov dword ptr [reg+0x539c], src）7 处、读内存 38 处，另有 lea 1 处、x87 指令 3 处
    （fld/fmul/fstp 各 1，全在 0x50bf0b / 0x50c010 / 0x50c016 附近）。
C2. 语义：0x539c 是一个 0 基索引，索引范围 0..3。
    支撑证据一：0x6a7d30..0x6a7d53 有计数器循环 inc esi / add edi,0xf94 / cmp esi,4 / jl，循环体内 0x6a7d3c 做 cmp esi,[ebp+0x539c]。
    支撑证据二：0x6a7eac 起 lea ebx,[esi+0x1598]，体 0x6a7eb2 写 [ebx-0x10]=0，步长 add ebx,0xf94 与 add edi,0x60，终止 cmp edi,0xb07dc8；
    配 0x6a7ea7 mov edi,0xb07c48 得区间 0xb07c48..0xb07dc8 = 0x180 = 4 x 0x60，即全局 4 元素数组，每元素 0x60 字节。
C3. 该索引同时用于两套并行数组：全局数组基址 0xb07c48（元素 0x60 字节），以及对象内数组
    基址 this+0x1544、步长 0xf94（0x6a7f01 与 0x6a8031 的 lea ebp,[esi+eax*4+0x1544]，其中 eax = idx x 997，
    997 x 4 = 3988 = 0xf94）。请自行复算 0x6a7ef4..0x6a7f01 与 0x6a8022..0x6a8031 的算式，确认乘数链得出 0xf94。
C4. 0x6a7ed7..0x6a7ee9 把 idx 变换成 0xb07c48 + idx*0x60 作为 ecx 调用 0x723ea0；
    请独立定界 0x723ea0 的函数体（入口、指令数、末指令、是否 ret 4），并给出它对该指针第一个 dword 的读或写。
C5. 7 个写点的取值来源分类：请对每个写点列出前 8 条指令，判定来源是循环计数器、栈参数（如 [esp+4]）
    还是全局常量。至少覆盖 0x6a4eae、0x6a5070、0x6a6534、0x6a691c、0x6a74b6、0x6a7605、0x6a798c。
C6. 反控三条：(a) disp 0x539d 与 0x539b 的站点数应为 0（证明 0x539c 是按指令边界对齐的真位移）；
    (b) disp 0x1544 的站点在 .text 应为 0（该基址只以 lea/add 立即数出现，证明对象内数组不是直接寻址）；
    (c) 用 objdump 对 0x6a7ef4..0x6a7f10 逐指令交叉，必须与 capstone 逐字节一致。

# 交付
写脚本 lead/next_re_20261117_r14/_cards/../ 之外的工作目录请用 /home/t628/projects/ra2-campaign-forge/_r280_lead/ 下你自己的文件名前缀 cardA_，
即 cardA.py 与输出 cardA.txt。脚本必须能独立运行（单条命令一次输出全部证据），末尾打印 TOTAL PASS=n FAIL=m。
每个 PASS/FAIL 行带你自己算出的数字。禁止预估、禁止把「应该」写进结论。
卡面与输出文本禁止出现反引号字符。不要追查 harness / re-tool / server.py / re_guardian.py 源码，不要做元审计。
