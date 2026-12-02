# R228-EXEC — 取证：两张相邻 vftable 的 7 槽函数体语义与对象内存布局偏移集合

## 边界
只读既有文件；允许在 _r228/ 下新建文件，文件名必须以 x_ 开头。不改任何既有文件，不派子代理。
工作目录 /home/t628/projects/ra2-campaign-forge。目标 ra2bench/gamemd.exe。
先自校验 sha256 == 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，不等立刻停止并报告。
工具只允许 python3 + capstone + pefile。禁止 pip install / 联网 / ghidra / objdump / grep 大文件整读。
段表（VA 形态）：.text VA 0x401000 off 0x1000 rawsize 0x3e0000 vsize 0x3df38d；.data VA 0x812000 off 0x412000 rawsize 0x6c000；.rdata VA 0x7e1000 off 0x3e1000 rawsize 0xc2000。
.text 的 VA 到文件偏移：off = 0x1000 + (VA - 0x401000)。本卡所有地址都是 VA。
可复用 _r227/lib_pe.py（提供 DATA / f2o / sec_of / SECS / TEXT_VA0 / TEXT_VA1），sys.path.insert 后 import lib_pe 即可。

## 硬约束
1. 防 OOM：全 .text 扫描只能用 disasm_lite 或 64KB 分块流式；禁止对整段 .text 开 detail=True；禁止百万级列表常驻（要存地址就存到 array 或只存命中）。
2. capstone disasm_lite 的元组是 (address, size, mnemonic, op_str)，mnemonic 在索引 2、op_str 在索引 3；不要拿错下标（历史上有子代理因此全判 0）。
3. 反汇编必须从函数入口开始，不允许从函数中部起 disasm（会得乱码）。
4. 回合上限 24，必须一次到位：写 1 到 2 个脚本，一条命令输出全部结论，脚本总执行控制在 500 秒内。
5. 所有数字自己实测，不要照抄下面的主张值；发现与主张不符，如实写 DISAGREE 与你的实测数字。

## 已知前提（已由主会话实测，可复算，但你要自己重测）
两张 vftable 各 7 槽，开头地址分别是 0x7ed480（基类表）与 0x7ed9bc（派生类表）。
0x7ed480 前一个 dword 是 0x8055e0，0x7ed9bc 前一个 dword 是 0x805b10（MSVC COL 记录地址）。

## 任务（逐项输出实测）

### T1 槽表
按 dword 读 0x7ed480+4*i 与 0x7ed9bc+4*i（i=0..6），逐槽给出地址，并标出两表同址的槽与异址的槽，给出同址数、异址数、异址槽号列表。

### T2 每个函数体完整反汇编
对 T1 得到的 14 个地址（去重后可少于 14 个）逐个从入口反汇编到第一个 ret 为止（最多 60 条指令），输出 address mnemonic op_str。
重点判断并给出证据：每个函数体属于下列哪一类，并给出判据指令地址：
  - scalar deleting destructor（体内有 test 立即数 1 的分支 + 两个出口、其中一个 push 后 call 释放 + 另一出口 ret 立即数 4）
  - 内存释放型清理（体内有 call 指向 0x7c8b3d 或类似释放函数）
  - 线性查找（体内有 inc / cmp / jl 构成的循环，且读 [reg+4] 作数组基址）
  - 下标取元素（体内有 mov eax,[reg+4] 后 mov eax,[eax+reg*4] 然后 ret 立即数 4）
  - 求下标（体内有 sub 两个指针后 shr 立即数 2 然后 ret 立即数 4）
  - 数组比较（体内有 cmp 两个 [reg+8] 后 jne）
  - 容量设置/重分配（体内有 lea reg,[reg*4] 后 push 长度）
不确定就写 UNKNOWN，禁止猜测。

### T3 对象内存布局偏移集合
对 T1 的 14 个函数体，用正则从 op_str 中提取所有形如 [esi+N] / [ecx+N] / [eax+N] / [edx+N] / [edi+N] / [ebp+N] / [ebx+N] 的访问偏移（N 为十六进制或十进制，注意 capstone 对小位移输出十进制，必须同时兼容两种写法），按基址寄存器分组给出偏移集合与每个偏移的出现次数，并区分读/写（写入形态：mov dword ptr [reg+N], ... 或 mov byte ptr [reg+N], ...）。

### T4 构造点（谁把这两张表写进对象）
在 .text 中按 dword 字节模式检索立即数 0x7ed480 与 0x7ed9bc，给出全部命中地址；对每个命中地址，从最近的指令起点（用 disasm_lite 全表地址二分查找）起反汇编 8 条，输出该指令文本，并说明它是 mov [reg+N], 0x7ed... 形态（给出 N）还是别的形态。
同时输出：这些构造函数体内对同一对象（同一基址寄存器）初始化的偏移序列（例如 mov [esi+4], ebx 之类），给出偏移序列与出现次数。

### T5 独立复算两条口径
- 0x7ed480 与 0x7ed9bc 两个表是否各自都恰好 7 个连续 .text 指针（向后 8 个 dword 内第一个非 .text 指针的偏移就是表尾），给出表尾地址与非 .text 那个 dword 的值及其所属段名。
- 全文件（逐段 raw 字节）统计 dword 0x6f06e0 的出现次数，以及全 .text 中对齐的 call/jmp 立即数等于 0x6f06e0 的站点数与地址。两项都要给数字与地址列表（若为 0 就写 0）。

## 交付格式
一条命令输出：首行 sha256；然后 T1..T5 各节标题，每节给出你的实测数字与证据；最后一行 SUMMARY 写 CLEAN 或列出所有 DISAGREE 项。
禁止预估任何数字。
