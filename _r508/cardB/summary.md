# S508-R508-B 取证结论

## 二进制基线

SHA256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，大小 4825360 字节，ImageBase 0x400000。节表：.text VA 0x401000（VSZ 0x3df38d），.rdata VA 0x7e1000，.data VA 0x812000，.rsrc VA 0xb7a000，.detour VA 0xb93000。全部关键锚点入口字节已在 evidence.json 记录。

负控：错锚 +1/+2 命中全部为 0；deadbeef 字面与小端 imm32 命中均为 0。正控：区间内首槽写站点 2、三调用站点 3、0x4aef71 前序指令窗口 4、全段 call 0x69e580 为 5、call 0x004f4480 为 26，均非零。

## 数据流链表

0x69e580 ret 边界：4 个 ret（0x69e598/0x69e5a8/0x69e5bf/0x69e701），返回 eax 的最后定义在 0x69e6f8 mov eax,esi。0x69e5ae mov ecx,[edi+0x14] 与 0x69e5b1 cmp eax,ecx 对应全局 0xb077bc 的比较；0x69e6c7 mov ecx,[edi+0x14]、0x69e6cc mov [0xb077bc],ecx 完成回写；0x69e6ca mov esi,eax 把当前全局对象指针保存到 esi，0x69e6f8 mov eax,esi 将其作为返回值。0x69e7e0 的调用链是 call 0x69e580（0x69e7e0）到 test eax,eax（0x69e7e5）到 movsx edx,[eax+6]（0x69e7e9），ecx 来自 [esp+8]（0x69e7ed），索引按 24 字节步进（0x69e7f5/0x69e7f8），0x69e7c8 movsx ecx,[eax] 是从上述派生指针读取表项，不是直接把 0x69e580 返回的 eax 当作 0x4aef7c 的 eax。

0x4aef71 的调用字节 e8 caf71e00 解出目标 0x69e740，不是 0x69e580。0x4aef7c 区间内 eax 首槽写站点为 0，esi 来源为函数入口寄存器（0x4aef76 mov ecx,esi 仅转存，esi 在区间内无重定义）。0x4aef7c..0x4af277 到 0x69e580 的 eax 传播链断裂。

## 首槽写站点表

0x4aef92 mov dword ptr [esi],0x7e2104；0x4aefb6 mov dword ptr [esi],0x7e2070。两处均落在 0x4aef7c..0x4af277 内，写入基址是 esi 而非 eax。全 .text 用 C7 立即写模式统计：0x7e2104 共 41 处，0x7e2070 共 40 处，相隔不超过 0x30 的成对写 40 组；0x4aef92/0x4aefb6 是其中一组。0x4af2a0..0x4af800 范围内未检出这两个立即数的成对写（该区间检出的是 0x7e7f7c 写），因此 R507 B 的十次成对写口径应理解为全 .text 的 esi/ebx/edi 多族集合，而非单段 0x4af2a0..0x4af800。

## 三调用站点入参表

0x004f4480 函数体 0x4f4480..0x4f45a8：三个 call 0x6d3d10 位于 0x4f44df、0x4f44f4、0x4f4515。站点一前序 push 0/edi/eax（eax 来自 [0x88731c]，edi 来自 [esp+0xc]），站点二 push 1/edi/ecx（ecx 来自 [0x88731c]），站点三 push 2/edi/ecx（ecx 来自 [0x88731c]）；三个站点均读取 0x887324 到 ecx 作为同一参数。整组调用受 0x4f44c9 jne 0x4f451b 门控：若 0x53bae0 返回非零则三站点全部跳过。函数体内 0x8872fc 与 0x88732c 引用为 0；实际引用的模式槽是 0x88731c 与 0x887324。

## esi 源表与三族分离

0x4aef7c 族：写点 0x4aef92/0x4aefb6，esi 是函数入参寄存器，来自 0x69e740 调用路径的对象指针。0x88730c 族：绝对全局数据槽，.text 原始 dword 引用 229 次。ebx 族：0x004f4480 等站点使用全局 0x88731c/0x887324，ebx 亦非 esi。三族在静态层面没有收敛到同一寄存器或同一全局槽，H3 成立。

## 判定

H1 单链可达：拒绝。0x4aef71 调 0x69e740，0x69e580 的 5 个调用点全在 0x69e7a0..0x69e900 函数族，0x4aef7c..0x4af277 没有 eax 首槽写。

H2 断链：确认。0x69e740 返回对象的首槽确实由 0x4aef92/0x4aefb6 写虚表常量，但静态证据不能把它连到 0x69e580 的返回对象。

H3 三族分离：确认。

H4 模式互斥：静态不可判。三站点有 push 0/1/2 的类别差异，但 0x8872fc/0x88732c 不在 0x004f4480 函数体内引用，无法在本函数内证明两槽二选一。

## 仍缺证据（交 win-main）

运行期确认 0x69e740 返回对象与 0x69e580 返回对象是否同一身份；0x6d3d10 的间接调用落点与 0x7e2104/0x7e2070 虚表在运行期的解析结果；0x8872fc 与 0x88732c 是否在全局范围互斥切换。本轮未修改 EXE、FACT_INDEX、check_disc.py 或任何判据。
