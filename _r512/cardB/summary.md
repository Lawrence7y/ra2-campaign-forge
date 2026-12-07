# S512-R512-B 取证总结

角色 exec，家族 hy4。全部为本机静态取证；未启动 gamemd.exe，未做动态注入。产物 forensic.py、evidence.json、raw_results.json、summary.md 均在 _r512/cardB/。卡面与产物文本不含反引号。

## 方法

一次性脚本 forensic.py 只运行一次产出全部结果。PE 用 pefile 解析；callee 从函数入口 0x6d3d10 线性 detail 反汇编到真实 ret（0x6d4b48），窗口上限 0x10000，未对整段 .text 开 md.detail=True；全 .text 用 64KB 分块 disasm_lite 扫全局引用与负控；原始 E8 rel32 单遍字节扫描统计入站与两层上溯。

## 文件与映射

gamemd.exe 大小 4825360 字节，sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476。ImageBase 0x400000，5 个节：.text 0x401000 到 0x7e1000，.rdata 0x7e1000 到 0x812000，.data 0x812000 到 0xb79be4，.rsrc 0xb7a000 到 0xb93000，.detour 0xb93000 到 0xb96000。

0x4f4480 与 0x6d3d10 均在 .text，有文件字节。四个 0x887 全局 0x88731c、0x8872fc、0x887314、0x887324 均落在 .data 的未初始化尾部（delta 480028、479996、480020、480036，均超过 .data 原始大小 442368），无文件字节，属 BSS 式运行期数据。deadbeef 无映射。

## callee 与分支簇

callee 入口 0x6d3d10，真实 ret 在 0x6d4b48，跨度 3641 字节，共 1004 条指令。区间 0x6d3f30 到 0x6d4140 有 134 条指令。区间内 cmp 共 8 条，其中立即数 0 到 5 的命中 7 条（六个 cmp eax,3 加一个 cmp eax,1）。

Prologue 实证：0x6d3d10 sub esp,0xf4，随后 push ebx/ebp/esi/edi，0x6d3d1a mov ebp,ecx，0x6d3d1c sub esp,0x10。入口后 0x6d3d67 mov edi,[esp+0x110] 说明 esp+0x110 是入参第三栈参（与 R511 的 push 0/1/2 一致）。

跳向 0x6d407e 的前驱共 3 条，其中 je 一条：

- 0x6d3f7c je 0x6d407e：最近 flags 来源 0x6d3f73 test al,al；al 由 0x6d3f6c mov al,byte ptr [esp+0x10c] 写入。该条件既非第三栈参 esp+0x110，也非任何 0x887 全局。
- 0x6d3f89 jne 0x6d407e：flags 来源 0x6d3f86 cmp eax,3；eax 由 0x6d3f75 mov eax,[esp+0x110] 写入。
- 0x6d4055 jne 0x6d407e：flags 来源 0x6d4052 cmp eax,3；eax 由 0x6d4047 mov eax,[esp+0x110] 写入。

0x6d3f75 分支簇逐条：0x6d3f64 mov eax,[esp+0x14]，0x6d3f68 test eax,eax，0x6d3f6a jne 0x6d3fbf，0x6d3f6c mov al,[esp+0x10c]，0x6d3f73 test al,al，0x6d3f75 mov eax,[esp+0x110]，0x6d3f7c je 0x6d407e，0x6d3f82 test eax,eax，0x6d3f84 je 0x6d3f8f，0x6d3f86 cmp eax,3，0x6d3f89 jne 0x6d407e。

esp+0x110 在 callee 全程读 9 次写 0 次（R511 记为 9 读，修正窗口后仍为 9 读），地址：0x6d3d67、0x6d3f75、0x6d3fb3、0x6d3fbf、0x6d3ff4、0x6d4020、0x6d4047、0x6d411a、0x6d457b。

## 交换序列与交换后消费

交换段 0x6d4050 到 0x6d4080：0x6d4050 je 0x6d4057，0x6d4052 cmp eax,3，0x6d4055 jne 0x6d407e，0x6d4057 mov ecx,[0x88731c]，0x6d405d mov ebx,[0x8872fc]，0x6d4063 mov [0x88731c],ebx，0x6d4069 mov [0x8872fc],ecx，0x6d406f mov [esp+0x108],ebx，0x6d4076 mov [0x887314],ebx，0x6d407c jmp 0x6d4085，0x6d407e mov ebx,[esp+0x108]。确认 ecx 与 ebx 双暂存真实互换两个全局，并把新 0x88731c 值写入 esp+0x108 与 0x887314。

交换后（0x6d4080 到 0x6d4b48）对四个全局及 esp+0x108/0x110 的读写共 17 条不同地址，其中读 13 写 4；按字段：0x887314 九条，0x8872fc 三条，esp+0x108 三条，esp+0x110 两条。对 0x887314 与 esp+0x108 的直接读 8 条。明确消费指令与字节序列：

- 0x6d40f3 mov edx,[0x887314]，字节 8b1514738800；后续 xor ecx,ecx 与 mov [esp+0x20],edx，属寄存器装载后转存栈槽。
- 0x6d4556 mov ecx,[0x887314]，字节 8b0d14738800；后续 0x6d455c mov edx,[ecx] 与 0x6d455e call dword ptr [edx+0x60]，属地址计算加间接调用，是明确消费。
- 0x6d46aa mov ecx,[0x887314]，字节 8b0d14738800；后续 0x6d46b0 push ecx、0x6d46b1 mov ecx,0x89c3b0、0x6d46b6 call 0x430ac0，属调用参数传递，是明确消费。
- 0x6d4565 mov ebx,[esp+0x108]，字节 8b9c2408010000；后续 mov [0x887314],eax 与 mov edi,[esp+0x110]。
- 0x6d4758 mov ebx,[esp+0x108]，字节 8b9c2408010000；后续 0x6d475f jmp 0x6d4582 与 0x6d4766 call 0x43b150。

消费分类统计：8 条直接读中 feeds_addr_or_call 3 条，reg_load_only 5 条。0x887314 在交换后既有读也有写（写：0x6d4105、0x6d456c、0x6d4639、0x6d4934），说明它是被持续维护的活动字段，不是只写字段。

## 全 .text 全局引用与调用链

64KB 分块 disasm_lite 精确引用四全局共 903 处，按全局：0x887324 461、0x887314 300、0x88731c 111、0x8872fc 31；分布在 298 个函数入口下，完整逐地址与逐函数表在 raw_results.json。

原始 E8 rel32 扫描到 0x4f4480 的一层入站 26 处，0x6d3d10 一层入站 3 处（0x4f44df、0x4f44f4、0x4f4515，均在 0x4f4480 函数体内）。对 26 个一层站点按所在函数上溯，覆盖 13 个调用者函数，二层入站合计 22 处（例如 0x55d360 有 6 处，0x4c6cb0 与 0x648350 等各 2 处）。两层合计 51。结论：调用链可静态直接追两层，不属于全部间接或数据失同步。symbols.json 为 dict 结构但 .text 内可解析地址 0，函数入口集合由 E8 目标构成共 20187 个，故上溯依赖 E8 目标近似入口，未使用符号辅助。

## 正反控自测

正控 6 项均非零：区间指令数 134、je 前驱数 3、六组分支命中 7、交换后消费指令数 17、两层入站合计 51、全局引用数 903。负控全部为 0：全局引用错锚加1、加2、deadbeef 均为 0；E8 误锚 0x4f4481、0x4f4482、0x6d3d11、0x6d3d12、deadbeef 均为 0。

## 判定表

H1 额外门控：支持。je 0x6d407e 条件来自 byte [esp+0x10c]（0x6d3f6c 写入、0x6d3f73 test），与第三栈参 esp+0x110 及 0x887 全局无关；它位于六组模式分流之前，构成额外门控，状态位来源指令已定位。

H2 同一枚举：部分支持。另外两条到 0x6d407e 的前驱（0x6d3f89、0x6d4055）确实由 cmp eax,3 与 esp+0x110 决定，六个 cmp 也同属该枚举；但je 门控本身不来自该枚举，故不能说六个分支全在同一条件下无额外门控。

H3 明确消费：支持。0x887314 与 esp+0x108 在交换后有直接读，且给出地址与字节序列；其中 0x6d4556 到 0x6d455e 与 0x6d46aa 到 0x6d46b6 构成明确的地址计算或调用参数消费。

H4 静态不可判：对调用链不成立（两层 E8 上溯明确）；仅在其限定范围内部分成立，即四个 0x887 值位于 .data 未初始化尾部，运行期取值静态不可判。

## 仍缺 win-main 动态证据

byte [esp+0x10c] 的运行期取值及它是入参还是对象派生状态；四个 0x887 双字的运行期值；实战中实际出现的模式值 0 到 5；0x6d455c 处 [edx+0x60] 的虚调用目标。
