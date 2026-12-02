# R229 执行卡 EXEC2（只读取证；只允许新增 _r229/x2_*.py 与 _r229/x2_exec.txt）

工作目录 /home/t628/projects/ra2-campaign-forge
二进制 ra2bench/gamemd.exe；PE 助手 _r227/lib_pe.py 提供 DATA(mmap) / f2o / sec_of / SECS / TEXT_VA0 / TEXT_VA1 / IMAGEBASE。
已知：capstone 32 位、md.disasm_lite() 全段线性扫描得到 1392592 条指令；线性扫描会在个别函数失效步（例如 0x720700 附近把数据当指令），因此凡是关键结论都要同时用「对齐 call/jmp 目标」与「e8/e9+rel32 暴力字节扫」两种口径。

## 目标：确定函数 0x408080 的宿主类（四项，一次运行全部输出）
T1. 函数 0x408080（11 条，0x408080..0x40809e，ret 在 0x40809d）体内 lea eax,[esi+0xa4] + push 0x50 + push edx + call 0x7c91d0 + mov byte [esi+0xf3],0。
    请确认 0x7c91d0 是否为 strncpy 家族（给出其函数体的前 25 条指令、是否有 3 个栈参、返回什么），并给出它的全部直接 call 目标。
T2. 构造器 0x407860（对象大小参数 0x1b58，体内 call 0x4072d0 / 0x4036c0 / 0x4084e0 / 0x4085a0，含 mov edi,0x8162c8）。
    请给出 0x407860 的**完整**函数体反汇编（不要在任何中途 ret 处截断：终止判据用「ret 之后紧跟 >=2 个连续 0x90 或 0xCC」），并列出体内**全部** mov dword ptr [reg], imm32 中 imm32 属于「vftable」的项。vftable 判定：该 imm32 处（V）的前一个 dword 是 COL 指针（COL 判据：+0 为 0/1/2、+4 为 mdisp、+8 为 0、+12 指向 .data 的 TD、+16 指向 .rdata 的 CHD），且 TD+8 的内联名以 .?A 开头、以 @@ 结尾；表基址是 V = COL 指针的下一个 dword。
    输出格式：地址, vftable 地址, COL 地址, 类名（TD+8 字符串）。
T3. 0x407860 的全部调用者（两口径），每个调用点前 8 条指令，标出调用前 ecx 来自哪条指令；对每个调用者所在函数，再向上追 1 层（最多 2 层），给出该函数体内 vftable 安装项（同 T2 格式）。目标：找到「对象是哪个类的实例」。
T4. 0x408080 三个调用点 0x72073e / 0x752311 / 0x752afc 所在函数分别是 0x720590 / 0x752301 / 0x752aec（若边界与你算出不同请以你实测为准并说明）。
    对这三个函数：给完整反汇编，标出 edx 传入的字符串（0x844750 / 0x84667c / 0x846688），并给出这三个函数各自的调用者列表与「该函数是否被写入 vftable」。
    另外给出全局变量 0xb1d4cc 与 0xb1d480 的全部读写站点（地址 + 指令），以及 0x87e740/0x87e744/0x87e750/0x87e754 四个 dword 的初值（若是 .data 里的指针，请给出其指向的字符串）。

## 硬约束
- 严禁对整段 .text 开 detail=True 一次性 disasm；用 disasm_lite 全段 + 单点 md.disasm。
- 每个数字实测；不确定写 UNKNOWN。
- 输出写 _r229/x2_exec.txt，最后给 6 行以内摘要。
- 不得修改 lead/ 任何文件，不运行 re-tool。
