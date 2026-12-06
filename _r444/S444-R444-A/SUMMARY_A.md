# S444-R444-A SUMMARY_A (hy4 / executor)

- 申请轮次：80；实际轮次：25；OVERTIME：无（由主会话回填）
- 家族/模型：hy4 / work/cn:hy4flash-free
- 范围：仅静态取证；未启动 gamemd.exe；未改任何业务/门禁/台账/四件套/FACT_INDEX。

## 结论（候选解释判定）

**H1（基址+索引）为主，H3（静态不可判）成分并存；H2（双指针）被反证。**

1. 写回值不是“叶子函数返回值 eax”原样使用：调用方 0x7C93F9 `call 0x7CF7BD` 返回后，0x7C93FF `test eax,eax` 只做判空，0x7C9404/0x7C9405 `push esi`/`push eax` 传入 0x7CF7E8；在 call 与 push 之间未发现 eax/esi 改写（E5 mid writes = []）。但 0x7CF7E8 内部 eax 被 `mov eax,[ecx+0x10]`、`and [eax+esi*4+0x44],edi` 等作为索引/基址使用；到写回前，W6 显示 **eax 在 0x7CFB00 被 `mov eax,[ebp+8]` 重新装载**，而 esi 在写回前没有新的寄存器写者。因此 0x7CFB03 写入 0xB78B90 的是 `[ebp+8]` 参数值，不是 0x7CF7BD 返回值本身。
2. `[ebp+8]`（0x7CF7F1、0x7CF867、0x7CF88C、0x7CF925 等）被作为对象基址字段使用：`mov ecx,[ebp+8]` → `mov eax,[ecx+0x10]`、`and [eax+esi*4+0x44]`、`and [eax+esi*4+0xc4]`，即“对象字段位图首地址 + 索引*4”形式；同时 `and [ecx]`、`and [ecx+4]` 直接对 `[ebp+8]` 对象头清位。这与读取侧 0x7D02BE `mov eax,[0xB78B90]`、0x7D02CB `mov ecx,[0xB78B88]`、0x7D02D9 `add ecx,[eax+0xc]`、0x7D030B `and [eax+ecx*4+0xc4],0` 的“基址+索引*4+偏移”语义一致。
3. esi 来自调用方 `mov esi,[esp+8]`（0x7C93E9，函数入参），在 0x7CF7E8 内派生为 `esi=edx-[ecx+0xc]` 后 `shr esi,0xf`（0x7CF7F9/0x7CF7FB/0x7CF805，类似块/段索引），之后未被作为可解引用指针使用；写入 0xB78B88 的是 esi。读取侧把它当 ecx 索引，静态证据支持“索引/状态标量”而非“第二个指针”。
4. **H2 反证**：esi 写入侧是标量派生（`shr 0xf`），没有 `lea`/`mov [reg+field]` 产生地址；写回后读取侧用 `ecx*4` 缩放并加常量 0xc4，符合索引而非指针；若 esi 本身是指针，`*4` 缩放与对象的 0x10/0xc4 字段布局无法同时成立。
5. **H3 保留成分**：0xB78B90 的 `[ebp+8]` 具体身份、esi 索引对应的运行期块号、以及读取侧 `[eax+0xc]` 的值都依赖运行期对象内容；静态证据只能证明结构语义一致，不能证明运行期对象身份或数值相等。

## 关键实测事实

- 文件 SHA256 = `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`（与期望一致）；size=4825360；VA→raw = VA-0x400000 经 PE 段表复核一致。
- 正控实测（按调度卡要求以实测为准）：0x7CFB03 = `a3908bb700` = `mov [0xB78B90],eax`（与给定 `a3088bb700` 不同：0x90 vs 0x08 为实测差异，实际目标是 0xB78B90）；0x7CFB08 = `8935888bb700` = `mov [0xB78B88],esi`（与给定 `890d888bb700` 不同：modrm 0x35=esi vs 0x0d=ecx，两者均为 mov [simm32],reg 编码）。
- 反控：虚构地址 0xB78B8E 字面量 `8e8bb700` 全文件命中 0；0xB78B08 命中 0；真实 0xB78B90 命中 21，0xB78B88 命中 8。
- W1（0x7CF7BD）：叶子内 eax 写入点为 0x7CF7BD `mov eax,[0xB78B94]`、0x7CF7C5 `mov eax,[0xB78B98]`、0x7CF7E0 `add eax,0x14`、0x7CF7E5 `xor eax,eax`；静态最后写者 0x7CF7E5 在 `jae` 失败分支，另一路径通过 0x7CF7E0 循环推进 eax，0x7CF7CD 的 `cmp eax,ecx` 与 `[eax+0xc]` 证明 eax 在叶子内是“块指针/遍历游标”。叶子 `ret` 在 0x7CF7E7，下一函数为 0x7CF7E8。
- W2（0x7CF7E8）：`[ebp+8]/[ebp+0xc]` 引用共 12 处；写站点 0x7CFB03/0x7CFB08 超出卡定的 0x140 窗口（W2 线性止于 0x7CF925），已用补充窗口 W4/W5/W6（共 0x30+0x10+0x110 字节）覆盖并以 W5 从 0x7CFB03 精确起点解码，避免 W4 在 0x7CFB02 的线性失同步。
- W3（0x7C93E0）：0x7C93E9 `mov esi,[esp+8]`；0x7C93F9 call 后到 push 前只有 pop/test/je，无 eax/esi 改写；0x7C9406 call 0x7CF7E8。
- 写回前最后写者（W6）：eax = 0x7CFB00 `mov eax,[ebp+8]`；esi 在 W6 窗口内无写者（保持 0x7CF7E8 派生值）。

## 边界声明

- 本结论只覆盖静态可见的数据流与寻址模式，不升格为函数指针语义、运行期对象身份或数值等价。
- 调度卡允许的产物仅 evidence.py、EVIDENCE.md、result.txt、SUMMARY_A.md；本轮未触碰其他文件。
