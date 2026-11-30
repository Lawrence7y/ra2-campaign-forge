# R266 卡 C · 只读跨家族复核报告（audit / deepseek-v4.1-flash）

## 0. 取证基线（可复算）

- 二进制：/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
  - size = 4825360 字节
  - sha256 = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
  - ImageBase = 0x400000；.text VA 0x401000 / raw 0x1000 / vsize 0x3df38d
  - .data VA 0x812000 / raw 0x412000 / raw size 0x6c000 / vsize 0x367be4
  - 因此 .data 的 raw 覆盖到 VA 0x87e000 为止，0x87e000 以上为按需零填的未初始化尾段。
- 反汇编输入：/home/t628/projects/ra2-campaign-forge/_r265/work_A/full_text.asm，行数 1401556，解析出 1392516 条指令，地址范围 0x401000..0x7e038c。
- 独立交叉验证工具：i686-w64-mingw32-objdump -d --start-address/--stop-address 直读 PE（不依赖 full_text.asm），以及对 PE 做原始字节模式扫描（b9 imm32 / c7 05 addr imm32 / a3 addr）。
- 结论中的每一个数字都能由第 4 节的最小命令独立复算。

## 1. 项目一：0x406b10 内 mov ecx,imm32 ; call 0x401000 的构造点个数，以及 0x87e1b8 的 ctor 站点

### 我的断言（对照口径）
- 0x406b10 函数体内以立即数做 ecx 的 ctor 调用有 8 个。
- 被构造的 9 个地址中，8 个在 0x406b10 内构造，0x87e1b8 在函数外构造。
- 0x87e1b8 的 ctor 站点只有 0x403efb 一处（前置 mov ecx 在 0x403eea）。

### 我算出的值

函数边界（按 ret + nop 填充确定）：0x406b10 .. 0x406d31（0x406d32 起 14 个 nop，下一函数 0x406d40）。

0x406b10 内的 8 个构造点（mov 地址 -> 被构造地址，call 地址）：

| # | mov ecx 地址 | 被构造地址 | call 0x401000 地址 | 紧随其后的槽写点 |
|---|---|---|---|---|
| 1 | 0x406b1f | 0x87e2c0 | 0x406b24 | 0x406b2e ds:0x87e73c = 0x87e2c0 |
| 2 | 0x406b29 | 0x87e4e0 | 0x406b38 | 0x406b42 ds:0x87e744 = 0x87e4e0 |
| 3 | 0x406b3d | 0x87e578 | 0x406b4c | 0x406b56 ds:0x87e740 = 0x87e578 |
| 4 | 0x406b51 | 0x87e450 | 0x406b60 | 0x406b6a ds:0x87e748 = 0x87e450 |
| 5 | 0x406b65 | 0x87e340 | 0x406b74 | 0x406b7e ds:0x87e74c = 0x87e340 |
| 6 | 0x406b79 | 0x87e6a0 | 0x406b88 | 0x406b92 ds:0x87e754 = 0x87e6a0 |
| 7 | 0x406b8d | 0x87e5f8 | 0x406b9c | 0x406ba6 ds:0x87e750 = 0x87e5f8 |
| 8 | 0x406ba1 | 0x87e3c0 | 0x406bb0 | 0x406bb7 ds:0x87e758 = 0x87e3c0 |

计数：函数内 call 0x401000 共 8 次，且 8 次的 ecx 来源都是立即数，与被写槽一一对应。被构造的 8 个地址集合与 8 个槽的写入立即数集合完全相等（集合相等校验 = True）。

0x87e1b8 的 ctor 站点（全文件 mov ecx,0x87e1b8 共 3 处，逐条判定）：

| mov 地址 | 紧随的调用 | 是否 ctor |
|---|---|---|
| 0x403eea | 0x403efb call 0x401000 | 是（唯一 ctor 站点） |
| 0x404580 | 0x404585 call 0x407170 | 否（这是 0x407170，位清零函数） |
| 0x40458a | 0x40458f call 0x401080 | 否（这是 0x401080，复位函数） |

补充：0x87e1b8 还以数据形式出现在 0x40570e（mov DWORD PTR [ecx+0x98],0x87e1b8），属于把该对象地址回填进别的对象，不是构造。

### 判据
- 函数内的判据：相邻窗口法——从 mov ecx,imm32 起向下扫，若在该次调用的下一个 call/jmp 之前没有对 ecx 的写，且该 call 目标为 0x401000，则计为一个构造点。这样能容纳 mov 与 call 之间插入的槽写指令 c7 05 ...。
- 0x87e1b8 的判据：对全文件所有 mov ecx,0x87e1b8 逐条看后续调用目标，只承认目标为 0x401000 的。
- 字节级复核：0x406b1f 实字节 b9c0e28700（mov ecx,0x87e2c0），0x406b24 实字节 e8d7a4ffff（rel32 -> 0x401000）；0x403eea 实字节 b9b8e18700，0x403efb 实字节 e800d1ffff。objdump 独立反汇编与 full_text.asm 完全一致。

### 是否一致
一致。函数内 8 个构造点成立；0x87e1b8 的 ctor 站点确实是 0x403efb 一处。

### 口径风险（必须写进结论的三点）
1. 如果把口径收紧成"mov ecx,imm32 与 call 0x401000 严格相邻"，全文件只有 1 处（0x406b1f/0x406b24），函数内只有 1 个。因为 7 处 mov 与 call 之间插入了 ds 槽写。所以"8 个构造点"必须显式声明用的是窗口法口径，否则数字无法复现。
2. 全文件 call 0x401000 共 18 次，其中只有 9 次 ecx 来自立即数（8 个在上表 + 0x87e1b8）。另外 9 次的 ecx 来自 lea/寄存器（0x40207a lea ecx,[ebx+0xd8]、0x4020df lea ecx,[ebx+0x10]、0x40222c lea edi,[esi+0xd8]、0x402415 lea ecx,[esi+0x10]、0x402528 lea ecx,[esi+0x10]、0x402d3f lea ecx,[ebx+0x68] 等），属于构造内嵌子对象。因此"0x401000 被调用 9 次"或"9 个构造点"这类说法会漏掉一半以上真实构造行为，不能说"总共只有 9 个 0x401000 构造调用"。
3. 0x87e1b8 不是"函数外被构造的唯一地址"这一逆命题也要小心：0x87e1b8 与 0x87e2c0..0x87e6a0 这 8 个地址不连续（0x87e1b8 比最小者 0x87e2c0 低 0x108），它们是两批对象，not 同一数组的一段。若有人据此断言"9 个槽是同一结构体数组"，是错的。

## 2. 项目二：8 个槽的写入点总数、写入立即数、槽索引到对象地址的映射

### 我的断言（对照口径）
- 8 个槽各 1 个写点，映射非恒等。

### 我算出的值

立即数写入（指令形式 c7 05 <slot> <imm32>，字节级全文件扫描计数，每槽 1 处）：

| 槽索引 | 槽地址 | 写点地址 | 写入立即数 |
|---|---|---|---|
| idx0 | 0x87e73c | 0x406b2e | 0x87e2c0 |
| idx1 | 0x87e740 | 0x406b56 | 0x87e578 |
| idx2 | 0x87e744 | 0x406b42 | 0x87e4e0 |
| idx3 | 0x87e748 | 0x406b6a | 0x87e450 |
| idx4 | 0x87e74c | 0x406b7e | 0x87e340 |
| idx5 | 0x87e750 | 0x406ba6 | 0x87e5f8 |
| idx6 | 0x87e754 | 0x406b92 | 0x87e6a0 |
| idx7 | 0x87e758 | 0x406bb7 | 0x87e3c0 |

关键补充（与"各 1 个写点"不符的一处）：
- 0x87e73c 还有第二个写点 0x406c4c，指令为 a3 3c e7 87 00（mov ds:0x87e73c,eax），eax 来自 0x406c40 的 add eax,0x68，而 eax 来自 0x406c3a 的 mov eax,ds:0x87e728。即运行时该槽会被改写为动态指针 [[0x87e728]+0x68]。
- 字节级依据：0x406b2e 前 2 字节 = c705（立即数写），0x406c4d 前 2 字节 = 30a3（a3 的 ModRM 0x30 属上一条指令，a3 才是 mov ds:moffs32,eax）。原始 operand 扫描显示 0x87e73c 在全文件共 6 处出现：1 次 c705 立即写、1 次 a3 寄存器写、4 次 8b0d 读。
- 其余 7 个槽在全文件只出现 c705 立即写 1 次 + 8b0d/8b15 读取若干次，无第二处写。逐槽统计（写点 / 读点 / operand 总出现次数）：0x87e740 1/9/10、0x87e744 1/8/9、0x87e748 1/8/9、0x87e74c 1/4/5、0x87e750 1/15/16、0x87e754 1/5/6、0x87e758 1/30/31。
- 因此"8 个槽各 1 个写点"的正确表述应为：7 个槽各 1 个立即数写点；0x87e73c 共 2 个写点（1 个立即数 + 1 个寄存器/动态）。

映射与恒等性判定：

| 槽索引 | 槽地址 | 对象地址 | 对象按地址排序的秩(1..8) | 是否恒等 |
|---|---|---|---|---|
| idx0 | 0x87e73c | 0x87e2c0 | 1 | 否 |
| idx1 | 0x87e740 | 0x87e578 | 6 | 否 |
| idx2 | 0x87e744 | 0x87e4e0 | 5 | 否 |
| idx3 | 0x87e748 | 0x87e450 | 4 | 否 |
| idx4 | 0x87e74c | 0x87e340 | 2 | 否 |
| idx5 | 0x87e750 | 0x87e5f8 | 7 | 否 |
| idx6 | 0x87e754 | 0x87e6a0 | 8 | 否 |
| idx7 | 0x87e758 | 0x87e3c0 | 3 | 否 |

- 恒等性：0/8 命中，映射非恒等（8 个位置无一满足 slot == object）。
- 但映射并不是随机的：它与 ctor 调用顺序严格对齐。ctor 顺序为 0x87e2c0, 0x87e4e0, 0x87e578, 0x87e450, 0x87e340, 0x87e6a0, 0x87e5f8, 0x87e3c0，即"第 k 个被构造的对象写进第 k 个被写的槽"，而槽的被写顺序是 0x87e73c, 0x87e744, 0x87e740, 0x87e748, 0x87e74c, 0x87e754, 0x87e750, 0x87e758。与地址升序相比只有两对交换：0x87e740 与 0x87e744 交换，0x87e750 与 0x87e754 交换。
- 对象地址升序相邻间距：0x80, 0x80, 0x90, 0x90, 0x98, 0x80, 0xa8，不等步长，说明不是同一结构体的规则数组，不能把"槽索引 = 对象数组下标"当结论用。

### 判据
- 写点：对 PE 原始字节做模式匹配。立即数写匹配 c7 05 + 4 字节小端槽地址 + 4 字节立即数；寄存器写匹配任意位置出现该 4 字节小端槽地址，再看其前 2 字节判断是 c705 / a3 / 8905 / 8b0d / 8b15 / 其它。c7 05 与 a3 都是"写 ds:绝对地址"，8b0d/8b15 是读。
- 映射：取每个槽唯一的 c7 05 立即数作为该槽承载的对象地址。
- 交叉验证：objdump 独立反汇编 0x406b10..0x406d32 逐条与上表一致；0x406c4c 的 a3 指令在 objdump 独立输出中同样是 mov %eax,0x87e73c。

### 是否一致
部分一致。"映射非恒等"一致；"8 个槽各 1 个写点"不一致——0x87e73c 有 2 个写点（0x406b2e 与 0x406c4c）。若最终结论要写"各 1 个写点"，必须补一句 0x87e73c 例外。

### 口径风险
1. 槽都落在 .data 的未初始化尾段（raw 覆盖止于 VA 0x87e000，槽在 0x87e73c 以上），加载时是零初始化。若有人用"文件偏移 = VA - 0x400000"去直接读槽的初值，读到的其实是 .rsrc 段内容（例如 0x47e73c 处为 c8100000），会得出"槽有非零静态初值"的错误结论。这一条必须写进口径风险，否则容易污染后续静态推理。
2. 0x87e73c 被 0x406c4c 动态改写后，后续 4 处 8b0d 读到的并不总是 0x87e2c0。任何"槽内容恒等于 ctor 地址"的断言都依赖 0x406bc3 je 0x406cf8 那条分支走哪边，静态无法唯一确定。
3. 我只做了"写点"枚举，没有做"运行时哪些写点实际执行"的可达性分析，非主力家族不越界做动态结论。

## 3. 项目三：0x401170 的写入位移集合与位掩码，以及是否与 0x407100 里 [+0] 的置位位同一批

### 我的断言（对照口径）
- 0x401170 清 [ecx+0]、[ecx+0x50]、[ecx+0x28] 的 bit1（and 0xfffffffd）。

### 我算出的值

0x401170 全文（0x401170..0x40118b，函数体 28 字节，0x40118c 起 4 个 nop）：

| 地址 | 指令 | 作用 |
|---|---|---|
| 0x401170 | mov edx,DWORD PTR [ecx] | 读位移 0x0 |
| 0x401172 | mov eax,0xfffffffd | 掩码常量 0xfffffffd |
| 0x401177 | and edx,eax | 清 bit1 |
| 0x401179 | mov DWORD PTR [ecx],edx | 写回位移 0x0 |
| 0x40117b | mov edx,DWORD PTR [ecx+0x50] | 读位移 0x50 |
| 0x40117e | and edx,eax | 清 bit1 |
| 0x401180 | mov DWORD PTR [ecx+0x50],edx | 写回位移 0x50 |
| 0x401183 | mov edx,DWORD PTR [ecx+0x28] | 读位移 0x28 |
| 0x401186 | and edx,eax | 清 bit1 |
| 0x401188 | mov DWORD PTR [ecx+0x28],edx | 写回位移 0x28 |
| 0x40118b | ret | |

- 写入位移集合：{0x0, 0x50, 0x28}，共 3 个，写回地址 0x401179 / 0x401180 / 0x401188。
- 写入位掩码：单条 and 立即数 0xfffffffd（只清 bit1，即 0x2；其余 31 位保持不变）。没有第二条掩码常量。
- 字节依据：0x401170 起 28 字节 = 8b11 b8fdffffff 23d0 8911 8b5150 23d0 895150 8b5128 23d0 895128 c3；0x401172 处 4 字节立即数 = fdffffff。

0x407100 系族的位操作（同一片代码区，用来说明"是否同一批标志位"）：

| 函数 | 地址 | 指令 | 影响的位移与位 |
|---|---|---|---|
| 0x407100 | 0x407106 | mov DWORD PTR [esi],0x0 | 位移 0x0 整体清零 |
| 0x407100 | 0x407116 | or ecx,0x1 | 置 bit0 |
| 0x407100 | 0x407123 | mov DWORD PTR [esi],ecx | 写回位移 0x0（值 = bit0） |
| 0x407100 | 0x40713d | jmp 0x4071c0 | 尾跳转进入 0x4071c0 |
| 0x4071c0 | 0x4071d7 | test BYTE PTR [esi],0x1 | 测 bit0 |
| 0x4071c0 | 0x4071e1 | or al,0x2 | 置 bit1 |
| 0x4071c0 | 0x4071e3 | mov DWORD PTR [esi],eax | 写回位移 0x0 |
| 0x407150 | 0x407152 | or al,0x1 | 置 bit0（另写 [ecx+0x8] = edx 左移 16） |
| 0x407170 | 0x40717e | and edx,0xfffffffe | 清 bit0 |
| 0x407170 | 0x407183 | mov DWORD PTR [esi],edx | 写回位移 0x0 |
| 0x407170 | 0x407195 | mov DWORD PTR [esi+0x8],edi | 写 0x8（edi 左移 16） |

判定：不是同一批标志位。
- 0x407100 对 [+0] 只做两件事：先整体清零（0x407106），再置 bit0（0x407116/0x407123）。它自身从不置 bit1。
- 0x401170 清的是 bit1，位移是 0x0/0x28/0x50 三处。对 [ecx+0] 这一处，它清的 bit1 是被 0x4071c0 的 0x4071e1（or al,0x2）置起来的，不是 0x407100 置的；bit0 的置位者是 0x407150 / 0x407100，清零者是 0x407170。
- 也就是说同一位移 0x0 上有两个独立标志：bit0 = 已装载/已启动（set: 0x407116、0x407152；clear: 0x40717e），bit1 = 有未处理数据/需冲刷（set: 0x4071e1；clear: 0x401177）。
- 该 bit1 语义有旁证：0x4010a0 用 test al,0x2（al=2）依次检查 [ecx]、[ecx+0x28]、[ecx+0x50]，三处任一置位即返回 1。这与 0x401170 恰好在同样三个位移上清同一位互为镜像，强支持"0x401170 是那三块的 bit1 清除例程"。
- 另有一条结构性对应：0x401000 在 0x40100a / 0x401019 / 0x401028 三次调用 0x407100，ecx 分别是 esi、esi+0x28、esi+0x50；0x401080 在 0x401083 / 0x40108b / 0x401094 三次进入 0x4071c0，ecx 同样是 esi、esi+0x28、esi+0x50。0x401170 的位移集合 {0x0,0x28,0x50} 与这三次成组初始化的目标集合完全一致。所以"三处同批"成立，但"与 0x407100 置的位同批"不成立。

### 判据
- 逐指令读 0x401170 函数体（0x401170..0x40118b，用 ret 与 nop 填充定界），提取所有 mov DWORD PTR [ecx+disp],reg 形式的写回，记录 disp；提取 and reg,imm32 形式的掩码常量。
- 位语义按掩码逐位解释：0xfffffffd = ~0x2，只清 bit1。
- 同批判定标准：位移集合相同 且 位号相同 且（在同一函数内被置位）。逐条比对 0x407100、0x4071c0、0x407150、0x407170 的位操作。
- 字节级复核：0x4071e1 实字节 0c02（or al,2），0x407116 实字节 83c901（or ecx,1），0x407152 实字节 0c01（or al,1），0x40717e 实字节 83e2fe（and edx,-2），0x401172 实字节 b8fdffffff。

### 是否一致
一致，且比预期更明确。0x401170 确实对位移 0x0、0x50、0x28 用 and 0xfffffffd 清 bit1，掩码常量唯一。对"是否与 0x407100 里 [+0] 的置位位同一批"这一问，答案是：不是。0x407100 在 [+0] 只置 bit0；bit1 由同族的 0x4071c0（0x407100 尾部 jmp 会进入它）置位，再由 0x401170 清除。

### 口径风险
1. 若把"0x407100 里 [+0] 的置位位"理解为"调用 0x407100 所造成的 [+0] 全部置位"，那么因为 0x40713d 尾跳 0x4071c0、0x4071e1 会置 bit1，答案会翻成"部分同批"。必须明确"0x407100 函数体内"这个范围，否则两种读法结论相反。
2. 0x4071c0 置 bit1 有前置条件（0x4071d1 数据非空 je 0x40729d，0x4071d7 test bit0 为 0 则跳过），静态只能给出"可能置位"，不能断言每次调用都置 bit1。
3. 0x401170 的 3 个位移是硬编码的 0x0/0x28/0x50，与 0x407100 的单对象初始化（只碰 [+0]）不对称；若有人据此认为 0x401170 也处理 3 个独立对象而 0x407100 只处理 1 个，需要注意 0x407100 的 3 次调用分别针对 3 个对象，是"3 对象 x 1 位移"对"1 调用 x 3 位移"，不是结构不一致。

## 4. 最小可复算命令

以下命令只读，全部在 /home/t628/projects/ra2-campaign-forge 下执行。（为避免格式问题，命令以普通缩进行给出。）

项目一（函数内 ctor 计数，objdump 独立反汇编，不依赖 full_text.asm）：

    i686-w64-mingw32-objdump -d --start-address=0x406b10 --stop-address=0x406d32 ra2bench/gamemd.exe | grep -c "call   0x401000"

期望输出 8。

项目一（全文件 mov ecx,0x87e1b8 的 3 个站点，纯字节扫描）：

    python3 -c "import struct;d=open('ra2bench/gamemd.exe','rb').read();n=struct.pack('<I',0x87e1b8);i=0;h=[]
    while 1:
     j=d.find(b'\xb9'+n,i)
     if j<0:break
     h.append((hex(j+0x400000),d[j+5:j+10].hex()));i=j+1
    print(len(h),h)"

期望输出 3 [('0x403eea','893594e287'),('0x404580','e8e62b0000'),('0x40458a','e8eccaffff')]，看紧随 5 字节即可判定只有 0x403eea 后面是 call 0x401000（e8 00d1ffff）。

项目一（9 个立即数 ctor 站点，窗口法；同时给出函数内外划分）：

    python3 -c "import re;pat=re.compile(r'^\s+([0-9a-f]{6,8}):\t([0-9a-f ]+)\t(.*)$');ins=[(int(m.group(1),16),*m.group(3).split(None,1)) for m in map(pat.match,open('_r265/work_A/full_text.asm',errors='replace')) if m]
    r=[]
    for k,(a,m,o) in enumerate(ins):
     if m=='mov' and o.startswith('ecx,0x'):
      j=k+1
      while j<len(ins) and ins[j][1] not in ('call','jmp','ret','je','jne','jz','jnz'):
       if re.match(r'^(ecx|cl|cx),',ins[j][2]):break
       j+=1
      if j<len(ins) and ins[j][1]=='call' and ins[j][2]=='0x401000':r.append((hex(a),o,hex(ins[j][0])))
    print(len(r));[print(x) for x in r]"

期望 9 条，其中 8 条 mov 地址在 0x406b10..0x406d31 内，1 条为 ('0x403eea','ecx,0x87e1b8','0x403efb')。

项目二（8 槽立即数写点 + 原始 operand 出现次数，纯字节扫描）：

    python3 -c "import struct;d=open('ra2bench/gamemd.exe','rb').read()
    for s in [0x87e73c,0x87e740,0x87e744,0x87e748,0x87e74c,0x87e750,0x87e754,0x87e758]:
     w=[];i=0
     while 1:
      j=d.find(b'\xc7\x05'+struct.pack('<I',s),i)
      if j<0:break
      w.append((hex(j+0x400000),hex(struct.unpack('<I',d[j+6:j+10])[0])));i=j+1
     o=[];i=0
     while 1:
      j=d.find(struct.pack('<I',s),i)
      if j<0:break
      o.append(d[j-2:j].hex());i=j+1
     print(hex(s),w,len(o),o)"

期望每个槽 w 只有 1 条；0x87e73c 的 operand 序列首两项为 c705 与 30a3，后者即 0x406c4c 的第二个写点（a3 3c e7 87 00）。

项目三（0x401170 全文与掩码字节）：

    i686-w64-mingw32-objdump -d --start-address=0x401170 --stop-address=0x40118c ra2bench/gamemd.exe

期望看到 3 次 and 复用同一 eax=0xfffffffd，写回位移 0x0 / 0x50 / 0x28。

项目三（0x407100 与 0x4071c0 的位操作）：

    i686-w64-mingw32-objdump -d --start-address=0x407100 --stop-address=0x407140 ra2bench/gamemd.exe
    i686-w64-mingw32-objdump -d --start-address=0x4071c0 --stop-address=0x4071ef ra2bench/gamemd.exe

期望前者只有 or ecx,0x1（bit0），后者有 or al,0x2（bit1）。

槽区零初始化判定（用于排除"槽有静态初值"的误读）：

    python3 -c "import pefile;pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True);print([(s.Name.decode().strip(chr(0)),hex(0x400000+s.VirtualAddress),hex(0x400000+s.VirtualAddress+s.SizeOfRawData)) for s in pe.sections])"

期望 .data 为 0x812000，raw 结束于 0x87e000，因此 0x87e73c 及以上在 raw 之外、加载时零填。

## 5. 结论汇总

| 项 | 主会话预期 | 我算出的值 | 是否一致 |
|---|---|---|---|
| 1a 0x406b10 内构造点数 | 8 | 8（窗口法口径；严格相邻口径下为 1，全文件也是 1） | 一致（带口径附加条件） |
| 1b 0x87e1b8 的 ctor 站点 | 0x403efb 一处 | 0x403efb 一处（mov 在 0x403eea）；另有 0x404580/0x40458a 用同一 ecx 但调 0x407170/0x401080，非 ctor | 一致 |
| 2a 8 槽写点数 | 各 1 个 | 7 槽各 1 个；0x87e73c 有 2 个（0x406b2e 立即数 + 0x406c4c 寄存器 a3） | 不一致（差 1 处） |
| 2b 映射恒等性 | 非恒等 | 非恒等（0/8 命中），且是 ctor 顺序的对齐置换，仅两对槽地址交换 | 一致 |
| 3a 0x401170 写入位移 | [0]、[0x50]、[0x28] | {0x0, 0x50, 0x28}，写回 0x401179/0x401180/0x401188 | 一致 |
| 3b 0x401170 掩码 | and 0xfffffffd（清 bit1） | 唯一掩码 0xfffffffd，仅清 bit1 | 一致 |
| 3c 与 0x407100 [+0] 置位位同批？ | （未给预期，需回答） | 不同批：0x407100 只置 bit0；bit1 由 0x4071c0 的 0x4071e1 置、由 0x401170 清 | 我判定不同批 |

本次复核未修改任何托管文件（R14_COMMON / LEAD_LOCK / LEDGER / STATUS_BOARD / BOARD_ARCHIVE 均未触碰），只新增本报告。未派发子代理，未做动态执行，未追查 harness 与工具链源码。
