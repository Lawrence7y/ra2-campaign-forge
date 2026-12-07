# S507-R507-A 取证结论

## 1. 样本与方法

- 样本：ra2bench/gamemd.exe
- sha256：73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- size：4825360
- ImageBase：0x400000
- 节表：.text RVA 0x1000 VS 0x3df38d RAW 0x1000 RS 0x3e0000；.rdata RVA 0x3e1000 VS 0x30074 RAW 0x3e1000 RS 0x31000；.data RVA 0x412000 VS 0x367be4 RAW 0x412000 RS 0x6c000；.rsrc RVA 0x77a000 VS 0x18128 RAW 0x47e000 RS 0x19000；.detour RVA 0x793000 VS 0x2718 RAW 0x497000 RS 0x3000。
- 方法：forensic.py 一次性输出全部取证到 raw_results.json；全 .text 用 64KB 分块 disasm_lite 统计，目标与关键区间才开 detail；未运行 gamemd.exe，未做动态注入。
- 产物：forensic.py、raw_results.json、evidence.json、summary.md。

## 2. 0x7c8e17 分发器与 0x7c9442 / 0x7c946e 关系

0x7c8e17 的 14 字节为：6a01ff742408e8200600005959c3。逐条反汇编如下。

| 地址 | 字节 | 指令 |
| --- | --- | --- |
| 0x7c8e17 | 6a01 | push 1 |
| 0x7c8e19 | ff742408 | push dword ptr [esp + 8] |
| 0x7c8e1d | e820060000 | call 0x7c9442 |
| 0x7c8e22 | 59 | pop ecx |
| 0x7c8e23 | 59 | pop ecx |
| 0x7c8e24 | c3 | ret |

结论：0x7c8e17 只有一条直接 E8，目标是 0x7c9442；其自身不改 eax，返回语义完全取决于 0x7c9442。

0x7c9442 的函数体在 0x7c946d 以 c3 结束。其 E8/E9 为：

| 站点 | 字节 | 目标 |
| --- | --- | --- |
| 0x7c944d | e81c000000 | 0x7c946e |
| 0x7c9461 | e882720000 | 0x7d06e8 |

结论：0x7c9442 在 0x7c944d 直接调用 0x7c946e，随后在 0x7c9461 调用 0x7d06e8；0x7c9442 与 0x7c946e 是直接 E8 调用关系，而非同一函数入口。0x7c946e 的 ret 在 0x7c94bb。

0x7c946e 内三条关注 E8：

| 调用站点 | 字节 | 目标 |
| --- | --- | --- |
| 0x7c947e | e872450000 | 0x7cd9f5 |
| 0x7c9484 | e88a660000 | 0x7cfb13 |
| 0x7c948d | e8c4450000 | 0x7cda56 |

三个目标地址本身不是 E8 指令；它们是三个被调用函数的入口。以 ret 边界实测：0x7cd9f5 到 0x7cda55，0x7cfb13 到 0x7cfe1b，0x7cda56 到 0x7cda6a。三个目标之间没有交叉 E8/E9 互调；0x7cd9f5 内部有对自身的递归 E8 和对 0x7cda56 的直接调用，但跨目标集合复核中未形成目标间互调边。

## 3. 三目标分类表

| 目标 | 入口字节 | ret | 类别 | 关键证据 | 首槽写 |
| --- | --- | --- | --- | --- | --- |
| 0x7cd9f5 | 558bec8b450856833c85a8c28700008d | 0x7cda55 | 堆分配加全局缓存 | 0x7cda0e push 0x18，0x7cda10 E8 0x7c9430；全局表项 0x87c2a8 + index*4；命中缓存时经 ff15 间接调用返回 | 0x7cda38 mov [esi], edi |
| 0x7cfb13 | 558bec83ec14a1948bb7008b15988bb7 | 0x7cfe1b | 混合：全局指针加辅助调用 | 读全局 0xb78b94、0xb78b8c；调用 0x7cfe1c 和 0x7cfecd；末尾 lea eax,[edx+4] 返回对象内指针 | 5 处 mov [reg],reg，见下表 |
| 0x7cda56 | 558bec8b4508ff3485a8c28700ff15ec | 0x7cda6a | 透传或间接 | 无 E8、无全局 mov eax,[addr]；mov eax,[ebp+8] 后 push 全局表项并 call dword ptr [0x7e11ec] | 0 |

类别计数：堆分配加全局缓存 1，混合 1，透传或间接 1，纯查表单例 0。

0x7cd9f5 的关键语义：先按入参索引访问全局表 0x87c2a8。表项为 0 时，以 0x18 为大小直接调用 0x7c9430，把返回值放进 edi；失败路径调用 0x7cd917，再递归调用自身；随后若表项仍为 0，则经 ff15 0x7e11f4 间接调用初始化并把 edi 写入表项，否则调用 0x7c93e8；最后 push 0x11 调用 0x7cda56，并以 ff15 0x7e11e8 间接调用返回。首次路径含明确大小参数和直接分配调用，缓存命中路径返回全局表项。

0x7cfb13 的首槽或对象槽写入站点：

| 站点 | 字节 | 指令 |
| --- | --- | --- |
| 0x7cfbf7 | 8901 | mov [ecx], eax |
| 0x7cfdce | 890a | mov [edx], ecx |
| 0x7cfde1 | 890a | mov [edx], ecx |
| 0x7cfdf1 | 893e | mov [esi], edi |
| 0x7cfe12 | 8908 | mov [eax], ecx |

这些写入的目标寄存器来自表项/链表节点，并非全部可静态归约为固定虚表立即数；末尾 eax 来自 lea eax,[edx+4]，返回的是节点内地址而不是 eax 自身的首槽写。

0x7cda56 只有 7 条指令：mov eax,[ebp+8]；push dword ptr [eax*4 + 0x87c2a8]；call dword ptr [0x7e11ec]；ret。它是间接透传，静态不能收敛到堆分配或固定单例返回。

## 4. E8 入站表

全 .text 64KB 分块 disasm_lite 与纯字节 E8 rel32 扫描两种口径如下。

| 目标 | disasm_lite 直接 E8 站点数 | 原始字节 E8 站点数 | 备注 |
| --- | --- | --- | --- |
| 0x7c8e17 | 2334 | 2832 | 差值来自线性反汇编与纯字节扫描对齐口径不同 |
| 0x7cd9f5 | 21 | 55 | 同上 |
| 0x7cda56 | 32 | 71 | 同上 |
| 0x7cfb13 | 1 | 3 | lite 站点 0x7d33ab |
| 0x7c8e17 + 1 | 0 | 0 | 负控 |
| 0x7c8e17 + 2 | 0 | 0 | 负控 |

口径差异必须保留：raw 字节扫描会把数据或错位字节误计为 E8，lite 只统计线性反汇编识别为 call 的指令。二者都支持关注目标存在真实直接入站，且错锚没有入站。

## 5. 0x69e740 与 0x4aef7c 分支

0x69e740 的最后一个 eax 定义是 0x69e7c8 add eax,ecx。ecx 的最近定义为 0x69e7c1 mov ecx,[ecx+0x14]，来源类别是 memory_or_global。其上游是 0x69e7a0 call 0x69e580 返回的 eax，加 0x14 偏移后取字段值；即返回值是表基址加字段偏移，不是 eax 对象自身的首槽虚表写入。

0x69e740 函数体内对首槽 [reg] 的 mov 写入为 0，说明 eax=ecx+field 对象的首槽不在这个函数里写。

0x69e7e0 上游调用 0x69e580 后，从 eax+6、eax+index*24+8 等位置读取，随后在 0x69e818 到 0x69e820 分四步写入 ebx 指向的 16 字节结构：mov [ebx],ecx、mov [ebx+4],edx、mov [ebx+8],esi、mov [ebx+0xc],edi。这条链把表中读出的四个 word 组装成对象，并写了首槽 dword，但不写虚表立即数。

0x4aed70 到 0x4af2a0 区间的两个已知虚表写站点：

| 站点 | 字节 | 指令 |
| --- | --- | --- |
| 0x4aef92 | c70604217e00 | mov dword ptr [esi], 0x7e2104 |
| 0x4aefb6 | c70670207e00 | mov dword ptr [esi], 0x7e2070 |

区间内首槽立即数写总数为 3。0x4aef7c 的指令是 mov [esp+0x14],eax，紧接在 0x4aef71 call 0x69e740 之后，保存的是 0x69e740 返回的 eax。随后 0x4aef86 call 0x4aec60，再到 0x4aef92 和 0x4aefb6 对 esi 指向对象写虚表。静态数据表明 0x69e740 返回对象被保存为栈槽，两个虚表写作用于 esi，而不是直接作用于返回的 eax 对象；是否由 0x4aef7c 分支的 eax 经 0x4aec60 间接到达 esi，静态不能收敛。结论：沿 0x69e7e0 上游可以收敛到 0x69e580 的全局表读取和 16 字节结构写，但不能证明 0x69e740 返回 eax 对象的首槽虚表来自 0x7e2104 或 0x7e2070。

## 6. 正反控自测

正控全部非零：

- 0x7c8e17 的 disasm_lite 直接 E8 入站：2334。
- 0x7cd9f5、0x7cda56、0x7cfb13 的 disasm_lite 直接 E8 入站：21、32、1。
- 0x4aed70 到 0x4af2a0 区间已知虚表写：2。
- 0x7c8e17 内 E8 数：1。
- 0x7c9442 对 0x7c946e 的 E8 调用：1。
- 0x7cd9f5 内明确分配调用：1（push 0x18 后 call 0x7c9430）。

负控全部为零：

- deadbeef 字面命中：0。
- 0x7c8e17 + 1 与 + 2 的 14 字节完整匹配：0、0。
- 直接 E8 落到 0x7c8e17 + 1 与 + 2：0、0。

## 7. 假设判定与仍缺证据

判定：H4（混合），并带局部 H1 与 H3。

- 排除 H2：三个调用并非都只读全局表并返回固定地址。0x7cd9f5 有 push 0x18 后直接 E8 调用 0x7c9430，且写全局表项；0x7cfb13 有两个辅助调用和复杂表遍历；0x7cda56 是间接透传。
- 支持局部 H1：0x7cd9f5 的首次路径明确分配 0x18 字节对象并缓存到全局表。
- 支持局部 H3：0x7cda56 无 E8，返回 eax 来自入参，最终通过 ff15 间接调用目标；静态无法收敛落点。
- 0x7c8e17 的返回类别：不是固定大小新建对象，也不是纯查表单例；它调用 0x7c9442 到 0x7c946e 混合分支，首次可返回 0x18 字节分配并缓存，后续可返回表项或间接路径结果。因此归为 H4。
- 0x69e740 返回对象首槽虚表：沿 0x69e7e0 上游只能收敛到 0x69e580 的全局表读取和 16 字节结构组装，不能静态证明其首槽来自 0x7e2104 或 0x7e2070。

仍需 win-main 动态取证：

1. 运行期确认 0x7cda10 分配对象地址、0x87c2a8 表项、0x7cda56 间接调用返回的地址关系，判断三调用是否复用同一单例。
2. 采样 0x7cda56 的 ff15 0x7e11ec 与 0x7cd9f5 的 ff15 0x7e11f4、0x7e11e8 实际落点，收敛 H3 的间接目标。
3. 在 0x4aef7c 分支记录 eax、esi、esp+0x14 的实际值和 0x4aec60 返回，确认 eax 对象是否到达 0x4aef92 或 0x4aefb6 的首槽写。
