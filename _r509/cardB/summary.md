# S509-R509-B · 0x69e580 与 0x69e740 对象族、24 字节步进表基与 esi 入参收敛

## 元信息与取证口径

- 二进制：ra2bench/gamemd.exe，size 4825360，sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，ImageBase 0x400000。
- 节表：.text VA 0x401000 raw 0x1000 rsize 0x3e0000；.rdata VA 0x7e1000 raw 0x3e1000 rsize 0x31000；.data VA 0x812000 raw 0x412000 rsize 0x6c000；.rsrc VA 0xb7a000；.detour VA 0xb93000。
- 0xb077bc 落在 .data 的未初始化尾部（VirtualSize 0x367be4 大于 rsize 0x6c000），文件中无对应字节，故入口字节为空是正确的，不是错锚。
- 全 .text 用 64KB 分块 disasm_lite 统计，纯字节 E8 rel32 独立复核；detail 只用于有界函数体与命中地址。

## 三问结论

### 问题 1：0x69e580 返回的表基对象与 0x69e740 是否同族

结论：0x69e580 与 0x69e740 是同一对象族；0x69e580 返回的是懒加载的 24 字节步长表基指针，不是带虚表的 C++ 新对象。

关键实证：

- 0x69e740 在 0x69e79e mov ecx,esi，0x69e7a0 call 0x69e580，把自己的 this 直接传给 0x69e580；两者都读偏移 0 的字哨兵 cmp word ptr [this],-1，都触碰 +8、+0xc、+0x10、+0x14、+0x18、+0x1c 字段。
- 0x69e580 函数体 140 条指令、438 字节、5 个 ret；成功路径 0x69e6c2 mov eax,[0xb077b4] 后 0x69e6f8 mov eax,esi，返回缓存表基；失败路径 0x69e72f xor eax,eax 返回 0。0xb077b4 是缓存基、0xb077b8 是容量上限（初判 0x300000）、0xb077b0 是链表头。
- 全局 0xb077bc 回写：成功路径 0x69e6cc mov [0xb077bc],ecx，其中 ecx 来自 0x69e6c7 mov ecx,[edi+0x14]（缓存键）；失败路径 0x69e706 mov [0xb077bc],ebp，此处 ebp 为 0；读点 0x69e5a9 mov eax,[0xb077bc] 与 [this+0x14] 比较决定是否重建。
- 首槽虚表：0x69e580 的 first_slot_writes 为 0x69e64d mov [edi],0（edi 已被 0x69e653 重指向 [esp+0x10]，实为 +0xc 槽清零）与 0x69e657 mov byte [ebp],0（ebp = eax+0x10，偏移 0x10），没有写偏移 0 虚表；0x69e740 的 first_slot_writes 为空，只写 +0xc、+0x10、栈槽 0x7e16b0/0x7e1668。两函数均不写首槽虚表，H1 的虚表相等判据不适用（静态首槽集合为空，交集为空）。
- 因此 H1 第二条件（源表可由 0x69e580 返回指针加常量导出）成立，第一条件（虚表首槽相等）因两者都不写虚表而不适用；H2 分离族判据被 0x69e7a0 的 this 直接传递否决；H3 运行期虚表证据对本问不必要。

### 问题 2：0x4aef92/0x4aefb6 写 esi+0 的 esi 来源

结论：esi 来自 0x4aef59 call 0x7c8e17 的 eax 返回值，不是 0x69e740 返回，也不是 0x69e580 返回或函数入口参数。

关键实证：

- 0x4aef42 push 0x20，0x4aef59 call 0x7c8e17，0x4aef5e mov esi,eax；这是 32 字节堆分配（R509 A 卡证明 0x7c8e17 是缓存分配器 thunk）。
- 0x4aef71 call 0x69e740 的返回 eax 在 0x4aef7c mov [esp+0x14],eax 被保存，没有写回 esi；0x4aef76 mov ecx,esi 把 esi 作为 0x4aec60 调用的 rcx，与 0x69e740 返回值分离。
- 0x4aef92 字节 c70604217e00 即 mov dword ptr [esi],0x7e2104；0x4aefb6 字节 c70670207e00 即 mov dword ptr [esi],0x7e2070。这是运行期虚表写入，目标对象是 32 字节分配对象，与 0x69e580/0x69e740 表基对象不是同一族。
- 0x4aef71 调用 0x69e740 的压参序列：0x4aef34 push ecx、0x4aef42 push 0x20、0x4aef6e push ecx、0x4aef6f mov ecx,ebx，其中 ecx=ebx 是 0x69e740 的 this，入口栈参 [esp+0xd4] 是第二参。

### 问题 3：0x69e7e0 的 24 字节步进表与 0x69e580 表基对象是否同一数据结构

结论：是同一数据结构，源表地址就是 0x69e580 返回值加常量偏移。

关键实证：

- 0x69e7e0 入口 call 0x69e580，返回 eax 是表基；0x69e7e9 movsx edx,[eax+6] 读表头 count 字段并做边界检查。
- 0x69e7f5 lea ecx,[ecx+ecx*2]（索引乘 3），0x69e7f8 lea eax,[eax+ecx*8+8]，合起来是 base + 24*index + 8，即 24 字节步长、8 字节表头偏移的字段表。
- 源字段读：0x69e800/0x69e803/0x69e809/0x69e80e 对记录 +0/+2/+4/+6 做 4 次 movsx（16 位有符号到 32 位）。
- 目的写：0x69e812 mov eax,[esp+0x10]，0x69e816 mov ebx,eax，0x69e818/0x69e81a/0x69e81d/0x69e820 写 [ebx+0/+4/+8/+0xc] 四个 dword，输出结构是 16 字节四元 dword。
- 边界失败路径 0x69e829..0x69e852 从全局 0xb077a0、0xb077a4、0xb077a8、0xb077ac 填默认四元组，说明这些全局是默认色值/参数，不是独立表基。
- 因而 0x69e7e0 的源表可由 0x69e580 返回指针加偏移导出，H1 第二条件实测成立。

## 入站调用统计与两口径差异

- E8 直接调用 0x69e580：capstone_lite 0，纯字节 5（0x69e7a0、0x69e7e0、0x69e861、0x69e8d0、0x69e900）。capstone 漏掉的原因与 R508 相同：线性分块在 0x69e7e0 前的 0x9b 数据字节处失同步，纯字节口径为准。
- E8 直接调用 0x69e740：两口径均 13，站点 0x4211b4、0x421534、0x45e924、0x47f131、0x47f37c、0x4aeea0、0x4aef71、0x4b6da5、0x4b79de、0x4b810d、0x4b818c、0x4b82fb、0x7b9440；按调用者候选入口归类：0x47efe0 两个、0x4ae0b0 两个、0x4b6c30 两个、其余七个未能静态归到入口。
- E8 直接调用 0x69e7e0：capstone_lite 51，纯字节 54；纯字节多出 0x69083c、0x6908ac、0x69097c 三站，同属分块失同步漏检。
- 全局 0xb077bc 原始 dword 引用 5 站：0x69e30b、0x69e421、0x69e5aa（0x69e5a9 指令内的 disp 偏移）、0x69e6ce（0x69e6cc 内部）、0x69e708（0x69e706 内部）。

## 判定表

| 假设 | 结论 | 依据 |
| --- | --- | --- |
| H1 同族 | 部分成立（同族成立，虚表相等判据不适用） | 0x69e7a0 直接传 this；源表 = 返回 + 8 + 24*index；两函数都不写首槽虚表 |
| H2 分离族 | 对 580 与 740 否决 | this 直接传递证明同族；另有独立的 32 字节分配 esi 族 |
| H3 静态不可判 | 本问不需要；虚表运行期值仍需 win-main | 0x7e2104/0x7e2070 写入对象的运行期虚表解析 |

## 正反控自测

正控（实测非零）：E8 入站 0x69e580 = 5、0x69e740 = 13、0x69e7e0 = 54；0x69e7e0 的 24 字节步进编码链 2 条（0x69e7f5、0x69e7f8）；0x4aef92 写站点 1、0x4aefb6 写站点 1；0x69e740 字段写站点 5。

负控（实测为零）：所有锚点错锚加 1 与加 2 命中 0；deadbeef 小端字面 0；deadbeef 大端字面 0。

## 仍缺证据与 win-main 分工

- 0x7e2104 与 0x7e2070 两个虚表在 0x4aef92/0x4aefb6 写入的运行期取值与分支选择。
- 0xb077b4 表基缓存与 0xb077bc 键在 0x69e740 懒加载过程中的运行期身份。
- 0x69e7e0 输出四元组在索引越界时走 0xb077a0..0xb077ac 默认值的运行期语义（如颜色/参数默认值）。

以上三项需启动 gamemd.exe 或注入采样，留 win-main；t628 本机静态证据已收敛。

## 产物

forensic.py、evidence.json、raw_results.json、stdout.txt 均写在 _r509/cardB/。未修改 EXE、FACT_INDEX、check_disc.py 或任何判据；卡面与产物文本均无反引号。
