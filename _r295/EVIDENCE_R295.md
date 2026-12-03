# R295 静态本体取证（主会话复算 · 跨家族审计已复算）

- 轮次：R295
- 问题一：0x556520 中先装 0x7ed0a4 再调 0x490400 的那段代码，究竟是 LightConvertClass 构造器，还是析构器？同一 [esi] vptr 槽最终留下哪个值？
- 问题二：0x5f1960 清理的 [esi+0x38] 拥有者/指针来源是什么？0x59e2ea 与 0x59e2f2 两处 +0x38 读取是否同一对象布局？

## 一 · 待回答的问题与区分性观察

- Q1 候选解释 A：0x556520 是构造器，先装 LightConvertClass vptr 再装 ConvertClass vptr；候选解释 B：它是标量删除析构器，构造顺序相反。区分性观察：有无 `ret 4`、有无直接调用者、真构造器中 0x48e740 与 0x555e23 的先后顺序。
- Q2 候选解释 A：0x59e2ea 的缩放索引 +0x38 与 0x59e2f2 的标量 +0x38 是同族对象布局；候选解释 B：一个是有缩放步长的网格数组读取，另一个是整数哨兵/ID 槽。区分性观察：第二步是否有 `lea ecx,[ecx+ecx*4]`，以及 [eax+0x38] 后续是否被解引用为 vtable、是否出现 ff10 间接调用。

## 二 · Q1 字节实证

1. 语料：`_r281_lead/insn.tsv` 1,392,706 行、地址升序；原始 `ra2bench/gamemd.exe` sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`。所有引用指令 TSV 字节与 PE 原始字节逐字节一致。
2. `0x556520..0x556541` 共 18 条指令：0x556521 `mov esi,ecx`；0x556523 `c706a4d07e00` = `mov [esi],0x7ed0a4`；0x556529 `e8d29ef3ff` = `call 0x490400`（rel32 实算 0xffff9ed2 + 0x55652e = 0x490400）；0x55652e `test [esp+8],1`；0x556536 `call 0x7c8b3d`；0x55653e `mov eax,esi`；0x556541 `c20400` = `ret 4`。0x556520 直接 E8 调用者数量 = 0。`ret 4` + delete-flag 分支 + 零调用者 ⇒ 标量删除析构器，不是构造器。
3. 薄壳 0x490400：0x490402 `mov esi,ecx`；0x490404 `c70658537e00` = `mov [esi],0x7e5358`；0x49040a `call 0x490490`。symbols.json：0x7e5358 = ConvertClass（vfunc_count 1，唯一 0x491210），0x7ed0a4 = LightConvertClass（vfunc_count 2）。
4. 真构造器 0x555da0 有 3 个直接调用者（0x543264/0x543487/0x68dca2）；0x555dbc `call 0x48e740`（ConvertClass 基类构造，0x48e93b 装 0x7e5358），随后 0x555e23 `c706a4d07e00` = `mov [esi],0x7ed0a4`。构造顺序基类优先、派生类 vptr 最后安装；析构路径 0x556520 先装 0x7ed0a4 再由薄壳 0x490400 覆写为 0x7e5358，恰好互为镜像。两者共享偏移 0 的单一 vptr 槽，证明 LightConvertClass 的 ConvertClass 基类位于偏移 0。

结论 Q1：在 0x556529 返回时 [esi] = 0x7e5358（ConvertClass）。0x556520 是标量删除析构器，不是构造器；把它称为构造器是审计纠正的措辞错误。

## 三 · Q2 字节实证

1. `0x5f1960..0x5f19af` 模式：0x5f1966 `8b4e38` = `mov ecx,[esi+0x38]`；0x5f196d `8b01` = `mov eax,[ecx]`（取 vtable）；0x5f196f `push 1`；0x5f1971 `ff10` = `call [eax]`（虚槽 0，带 delete 标志）；0x5f1973 `897e38` = `mov [esi+0x38],edi`（置空）。后续清理的 0x50/0x04/0x0c 使用相同模式但调用 0x7c8b3d。
2. 直接调用者共 6 处，E8 rel32 全部实算命中 0x5f1960：0x5f0227、0x5f1673、0x5f16b0、0x5f1bab、0x5f3673、0x5f36b0。宿主函数 0x5f0222、0x5f1650、0x5f1b70、0x5f3650 函数体内均无任何 +0x38 操作数，即没有一个调用者在本地用 vtable 立即数播种 [esi+0x38]。宿主在偏移 0 安装的 vptr 为 0x7eefdc（NullModemClass）、0x7ec1d4（ConnManClass）；拥有者静态身份可知，但 [esi+0x38] 的 pointee 具体类静态不可判。
3. 全语料 `[esi+0x38]` 写入 191 处：157 处寄存器源、14 处立即数源，立即数站点 0x4717f6/0x4718b2/0x471973/0x47bc11/0x49cb33/0x4f7818/0x54343a/0x543480/0x6af37e/0x6af45c/0x6b6fbc/0x72a478/0x7b1ae1/0x7b27b1；其中 6 处解析到 VectorClass/DynamicVectorClass vtable（如 0x7f7a3c、0x7f322c），其余为 0xa、0xffff、0xffffffff 哨兵。故“唯一写入形式为寄存器源”的候选被证伪。
4. `0x59d510` 窗口：`0x59e2c2 mov edx,[0xabed10]`；`0x59e2d1 movsx ecx,word [eax+0x26]`；`0x59e2d5 imul ecx,[0x89c2dc]`；`0x59e2dc movsx edi,word [eax+0x24]`；`0x59e2e0 add ecx,edi`；`0x59e2e2 lea ecx,[ecx+ecx*4]`（×5）；`0x59e2e5 shl ecx,4`（×16）；`0x59e2ea 8b4c1138` = `mov ecx,[ecx+edx+0x38]`。元素步长 = 5×16 = 0x50（80 字节），不是单独 shl 4 的 16。
5. `0x59e2f2 8b4838` = `mov ecx,[eax+0x38]`，eax 来自 `0x59e2b7 call 0x578290`，窗口内无 eax 写入；随后 `0x59e2f5 cmp ecx,edi`（零）、`0x59e2f9 cmp ecx,0xffff`、`0x59e301 mov edx,[0xaa0e18]`、`0x59e307 mov [eax+0x38],edx`。窗口内无 call、无 `[ecx]` 解引用、无 ff10，故该槽是整数哨兵/ID 槽，不是指向带 vtable 对象的指针。0x59e2ea 读出的网格槽在 0x59e2ee 与对象指针 esi 比较，具有指针性，但没有指令把它与 ConvertClass 或 0x5f1960 的字段关联。

结论 Q2：两处 +0x38 读取源头不同、语义不同；共享偏移 0x38 本身不构成同一布局族的证据。0x5f1960 的 [esi+0x38] 是“取 vtable→间接调用→置空”的拥有指针，生产者静态未决；0x59e2ea 是步长 0x50 的网格数组读取，0x59e2f2 是整数哨兵槽。

## 四 · 正反控与复算

- 正控：0x556523 `c706a4d07e00`、0x556529 `e8d29ef3ff`、0x490404 `c70658537e00`、0x59e2ea `8b4c1138`、0x59e2f2 `8b4838`、0x5f1966 `8b4e38`、0x5f1973 `897e38`，全部 TSV/PE 双验一致。
- 负控：0x5f1976 使用 +0x50（非 +0x38）；标量 `8b4e38` 全语料 77 处；`8b4c1138` 全语料 4 处（0x58d9dd/0x59c844/0x59d37c/0x59e2ea）；0x5f1b70 宿主不安装 this-vptr。
- 主会话独立复算 `_r295/lead_recalc.py`：34 PASS / 0 FAIL。审计结论复算 `_r295/audit_recalc.py`：21 PASS / 0 FAIL，确认步长 0x50、14 处 [esi+0x38] 立即数写入、6 个调用者函数体内无 +0x38、0x556541 `ret 4`。
- 子代理用量：task 1205（hy4flash-free/exec，申请 80，实跑轮次见 wait 返回）交付 cardA.py/summary.json/cardA.txt；task 1206（hy4flash-free/exec，申请 80，实跑 21 轮，3.33 分钟，无 OVERTIME）交付 cardB.py/cardB.txt/summary.json；task 1207（deepseek/audit，申请 50，实跑 44 轮，11.78 分钟，[OVERTIME 11.78′ vs 8′ 预算]）交付 audit.py/audit.txt，其三条硬性证伪经主会话复算全部成立。
- 仍缺的证据：0x578290 函数体在 TSV 中缺失，无法静态确定 eax 对象类型；全局 [0xabed10]/[0xaa0e18] 语义无符号表注释；[esi+0x38] pointee 具体类需 win-main 动态取证，本轮不断言。
