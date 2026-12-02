# R253-A1 — 只读跨家族审计：对主会话 7 条断言逐条裁决

## 硬约束
- 只读：不得修改 /home/t628/projects/ra2-campaign-forge 下任何既有文件；产物只写 _r253_r17/a1/。
- 可用 python3 + capstone + pefile；.text VA 0x401000 raw 0x1000 VirtualSize 0x3df38d；.rdata VA 0x7e1000，.data VA 0x812000。
- 防 OOM：禁止 md.detail=True、禁止整段 .text 一次性 md.disasm()；用 md.disasm_lite() 分块。命令带 timeout。
- 一次到位：把所有复算写进一两个脚本，一条命令跑完；禁止逐条命令磨预算。

## 待审计断言（逐条给 CONFIRMED / REFUTED / PARTIAL，并给自己的独立数字）
A1. 0x7b19c0 是 .?AVWinsockInterfaceClass@@ 的构造函数，它把 vtable 0x7f79bc 存到 [esi+0]
    （指令 0x7b1a20 c706 bc797f00）。0x7f79bc-4 = 0x80eaf8 是该类的完整对象定位符，
    TD = 0x84d8d0，修饰名 .?AVWinsockInterfaceClass@@。
A2. 0x7b19c0 里 0x7b19c8 是 mov edx,0x7f7a1c（字节 ba 1c7a7f00），0x7f7a1c 的类名是
    .?AV?$DynamicVectorClass@PAUWinsockBufferType@WinsockInterfaceClass@@@@；
    随后同一条指令流内把 edx 存到 [esi+8]（0x7b19de）、[esi+0x20]（0x7b19f3）、
    [esi+0x38]（0x7b1a0e），三条都是 89 56 XX / 89 56 XX 形寄存器存。
A3. 0x7b1ab0 是 .?AVWinsockInterfaceClass@@ 的析构函数，它把基类 vtable 0x7f7a3c
    （.?AV?$VectorClass@PAUWinsockBufferType@WinsockInterfaceClass@@@@）写到同一组位移
    [esi+8]（0x7b1b2b）、[esi+0x20]（0x7b1b06）、[esi+0x38]（0x7b1ae1）——即构造/析构降级配对。
A4. 0x7b2db0 是 .?AVUDPInterfaceClass@@ 的构造函数（vtable 0x7f7a6c，存于 0x7b2e2d），
    它在 0x7b2db3 用 call 0x7b19c0 调用基类构造函数；它在 0x7b2db8 把 0x7f7aec
    （.?AV?$DynamicVectorClass@PAE@@）装载到 edx，并在 0x7b2ddd 存 [esi+0x3f338]、
    0x7b2e08 存 [esi+0x3f550]。
A5. 0x7b2e50 是 UDPInterfaceClass 的析构函数，它把基类 vtable 0x7f7b0c
    （.?AV?$VectorClass@PAE@@）写到 [esi+0x3f338]（0x7b2f46）与 [esi+0x3f550]（0x7b2f0f）。
A6. 每个这类成员子对象 sizeof = 0x18 字节：依据是前三个成员的位移差
    0x20-8 = 0x38-0x20 = 0x18，且最后一个被初始化的字段在 +0x14（dword，结束于 0x18）。
A7. 该对象由 0x52f443 push 0x3f5cc、0x52f448 call 0x7c8e17（operator new(size)）分配，
    在 0x52f456 call 0x7b2db0 构造，结果写进全局 0x887628。

## 你要额外自查的三点（不提分但计入报告）
X1 我是否把相邻 vtable 当成了槽：0x7f7a1c 的槽数若按 RTTI 给 8，则 0x7f7a1c+0x1c = 0x7f7a38
   正好是下一个 COL（0x7f7a38 → 0x80eb28），因此把 0x7f7a38 读成"第 8 号槽"是越界读。
   请独立确认这两个 vtable 是否在 .rdata 里相邻，并给出各自的真实槽数。
X2 A2/A4 这类寄存器形的存点数对"污染清除规则"高度敏感：请用你自己的清除规则独立统计
   全 .text 里"以寄存器为源、写内存、源寄存器此前由 mov reg,imm32(vtable VA) 装载"的存点总数，
   并给出覆盖到的 vtable VA 个数。重要：你自己算出的数可以不等于 458，只要说明规则。
X3 上述 5 条寄存器形存点里，是否有可能存在"中间有指令改写 edx"的反例：逐条给出装载点与
   存点之间的指令数，以及其间是否有任何一条指令写 edx。

## 输出
最后给一段 FINAL：A1..A7 逐条 verdict + 你的独立数字；X1..X3 各一段结论。产物落 _r253_r17/a1/。
