# R291I 证据：第7构造 0x5c93e0 虚表 0x7ee5f4 的 RTTI 归属与工厂来源

轮次：R291I（第 291 轮第三次静态本体推进）
开局问题：R291H 发现共享基类 0x5d5b60 的第7条调用来自构造 0x5c93e0（调用点 0x5c9403），该构造安装虚表 0x7ee5f4，RTTI 未核验。它是否第七个 Initializer<...>@MultiplayerGameMode？其工厂来源为何？
区分判据：vftable 减4处应为 COL，COL+0xc 应为 pTD，pTD+0xc 应给出类名。若类名含 Initializer 且 bases 含 InitializerBase@MultiplayerGameMode，则 H1；否则 H2。symbols.json 的 vtable/col/pTD/bases 必须与 PE 原始字节三处一致。

## 基准实测

| 项 | 实测值 |
|---|---|
| gamemd.exe sha256 | 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 |
| ImageBase | 0x400000 |
| .text RVA / 文件偏移 | 0x1000 / 0x1000 |
| .rdata RVA / 文件偏移 | 0x3e5000 / 0x3e5000 |
| 主会话 lead_recalc.py | 30 项检查全 PASS（EXIT=0） |
| cardA（task 1140，hy4flash-free/exec） | 17/80 轮，117 行输出，正反控齐全 |
| cardB（task 1141，hy4flash-free/exec） | 35/80 轮，11 项自测 10 PASS / 1 数据性 FAIL |
| cardC（task 1142，deepseek/audit） | 超 11 分无 audit.txt 落盘，按精确 PID 终止，记未交付 |

## 事实 1：RTTI 链闭合 —— 0x7ee5f4 属 Megawealth，非 Initializer

PE 字节层三处一致：
- vftable-4：0x7ee5f0 首 dword = 0x8063f8（COL）。
- COL：0x8063f8 的 +0xc = 0x82fce8（pTD）。
- pTD：0x82fce8 的 +0xc 起 C 串 = Megawealth@@。

symbols.json 中 vtable_va 为 007EE5F4 的类恰好一条：Megawealth，col_va=008063F8，type_descriptor_va=0082FCE8，bases=[Megawealth, MultiplayerGameMode]，vfunc_count=52，vfuncs[0]=005C9440。

PE 0x7ee5f0 起 8 dword 前 7 个槽 = 005c9440/005c0e30/005c0e40/005c0e50/005d62c0/005d6310/005d6340，与 JSON vfuncs 前 7 项逐字一致。

六 Initializer 独立对照：虚表 007EEEBC/007EEEB0/007EEEA4/007EEE98/007EEE8C/007EEE80，其 pTD+0xc 名串依次含 Initializer<...>@MultiplayerGameMode@@，bases 均含 InitializerBase@MultiplayerGameMode，vfunc_count 均为 2。0x7ee5f4 三者皆无。

裁决：H2 成立，0x7ee5f4 是 Megawealth 的虚表，属于 MultiplayerGameMode 派生类，不是第七个 Initializer。R291H 留下的“第7构造 RTTI 未核验”已闭合。

## 事实 2：虚表安装点与共享基类调用的相对位置

insn.tsv 中 0x7ee5f4 操作数级引用 3 条：
- 0x5c9408 mov dword ptr [esi], 0x7ee5f4（原始字节 c706f4e57e00）
- 0x5c9420 mov dword ptr [ecx], 0x7ee5f4（c701f4e57e00）
- 0x5c9443 mov dword ptr [esi], 0x7ee5f4（c706f4e57e00）

错位地址 0x7ee5f5 引用为 0。0x5c9403 是 call 0x5d5b60（原始字节 e858c70000），先调共享基类，再由 0x5c9408 安装虚表。R291H 摘要把 0x5c9403 描述成“装虚表 0x7ee5f4”是简写，精确字节层由本轮订正：调用与安装是相邻两条指令。

0x5c93e0 函数体窗口 0x5c93f0..0x5c9411 共 20 条指令：读 esp+0x10/0x18，压 6 参，0x5c9403 调 0x5d5b60，0x5c9408 装虚表，ret 0x18。函数体内唯一虚表写在 0x5c9408；0x5c9420 与 0x5c9443 属另外两个函数，本轮不符号化。

## 事实 3：工厂来源 —— 无同构第七工厂，H2

三路交叉验证（操作数文本、E8 解码、全 PE dword 扫描）一致：对 0x5c93e0 的静态直接 call 为 0 处。不得把 0x5c9403（call 0x5d5b60）混入本项。

六 Initializer 工厂同构复核：0x5d8170/0x5d81b0/0x5d81f0/0x5d8230/0x5d8270/0x5d82b0，push size 为 0x40/0x40/0x40/0x40/0x40/0x344，均含 call 0x7c8e17 分配器、压 6 参、各自构造、ret 0x18。0x5c93e0 不具备工厂形态，它是一个独立构造函数。

Megawealth 虚表 slot0 = 0x5c9440，在 insn.tsv 中静态直接 call 为 0；到达方式只能推断为经虚表间接调用，但静态无法确定唯一调用落点。cardB 关于“最可能经 slot0 虚调用到达”的表述为推断，不作为已证事实。

裁决：H2 成立，0x5c93e0 无与六 Initializer 同构的第七工厂。仍缺证据：调用方对象类型与 new size、运行期虚调用落点、是否被内联到更大构造函数 —— 均标注 UNDETERMINED，不得静态推断为运行时事实。

## 正反控

- 正控：sha256/ImageBase/.text 映射一致；symbols.json 单类命中；PE vftable[-1]、COL+0xc、pTD+0xc、前7槽四处一致；六 Initializer 名字与 bases 六行全中；三条 0x7ee5f4 引用；六工厂 push/ret 同构；主会话 30/30 PASS；cardA 正反控齐全。
- 反控：vtable_va=007EE5F0 无类命中；0x7ee5f4-8（0x7ee5ec）首 dword = 0x3f91df46 非 COL；0x7ee5f5 引用为 0；直接 call 0x5c93e0 为 0；Initializer 虚表 0x7eeebc 不含 005C9440；slot0 静态直接 call 为 0。
- cardB 自测 1 项 FAIL 是数据性失败（卡面预期 call 0x5c93e0 至少 1，实测为 0），如实记录，不编造调用点。

## 未取得 / 仍缺证据

1. 0x5c93e0 的调用方对象类型、new size、运行时虚调用落点（静态不可判定）。
2. 0x5c9420/0x5c9443 两个同虚表安装点的所属函数符号化。
3. 第 4 参数精确 C++ 类型与运行期值（承 R291H）。
