# R291B 静态本体证据 — 0x5d79d0 call [edx+4] 来源回溯与虚表 slot1 语义

## 0 开局问题与判据

承接 R297：元素构造链 0x5d79d0 ff5204 call dword ptr [edx+4] 是间接调用，目标未定；+0x28 写站点仍为 0。本轮两问：

1. 0x5d79d0 的 edx 能否静态回溯到具体对象/虚表赋值，从而确定 [edx+4] 指向的函数？H1 有静态唯一源；H2 运行期参数/跨函数传播不可收敛。
2. 虚表 0x7eed20 的 +4 槽 0x5d8550 函数体本身能否定语义、判定是否为分配器/工厂？H1 有分配/工厂证据；H2 否。

两张执行卡用独立证据线：A 卡从调用者回溯 edx，B 卡从被调函数体正向取证，互不共享结论。区分为主会话复算 + deepseek 只读审计。

## 1 子代理交付

- 1108 hy4flash-free/exec，卡 r291b-a-edx-backtrace，申请 80 轮，实跑 14 轮（2.82 分，无 OVERTIME），交付 _r291/r291b/cardA.py（302 行 sha 8a233569）与 cardA.txt（234 行 sha f5f90a15）。裁决 H2。
- 1109 hy4flash-free/exec，卡 r291b-b-slot1-semantics，申请 80 轮，实跑 14 轮（2.88 分，无 OVERTIME），交付 _r291/r291b/cardB.py（12524 字节）与 cardB.txt（5267 字节）。裁决 H2，并给出 slot1 的 operator== 语义。
- 1110 deepseek/audit，卡 r291b-c-audit，50 轮上限，后台回收中（见第 5 节）。结论须主会话逐条复算后采纳。

## 2 主会话独立复算（全部实测，不采信卡报告原文）

语料 sha 3677ef4c（1392706 行），gamemd.exe sha 73201cc0，symbols.json sha 4446f4f6，与 R297 一致。产物四文件反引号 0、CR 0。

PE 小窗口字节（pefile 按 RVA 读，未整段 detail）：
- 0x5d79d0 16 字节 ff520433f689442434a070fdab00a801 —— 首条 ff5204 call [edx+4] 命中。
- 0x5d7a7e 8b4a28 —— 读侧正控。
- 0x5d7b4d 8910 / 0x5d7c10 8954b004 / 0x5d7c14 ff05b0fdab00 —— R297 构造链指令原文复核一致。
- 0x5d8550 32 字节 53568b7108578b7c24103b7708752733d285f67e198b41048b4f042bc88b388b —— slot1 入口与 insn.tsv 逐条一致。
- 0x5d8900 16 字节 568bf18b4604c70640ed7e00 —— slot0 入口，含 c70640ed7e00 mov [esi],0x7eed40。
- 虚表 0x7eed1c 起 32 字节 286f800000895d0050855d0030875d0010815d00e0875d0040815d0060815d00 —— -1 槽 COL 0x806f28 + 七槽 5d8900/5d8550/5d8730/5d8110/5d87e0/5d8140/5d8160。

A 卡复算（edx 来源）：
- 0x5d79d0 所在函数入口 0x5d7590，首个 ret 出口 0x5d7cc8，472 条指令（A 卡报 0x5d7589/479 条为边界口径差异，不影响结论）。
- operand-first 口径 edx 写 18 条（A 卡报 10 条为其限定"入口到 call 且排除部分 lea"口径）。关键写：0x5d79be 8b11 mov edx,[ecx] 是 call 前最后一条 edx 写，源为运行期 ecx 解引用；0x5d7bbd 8b15a0fdab00 mov edx,[0xabfda0] 是全局对象加载；0x5d7be3/0x5d7be8/0x5d7bea 为 memmove 长度算术。
- 全 18 条 edx 写中，无 lea/mov edx,[虚表立即数]（0x7e0000..0x7f0000），vtable-zone 计数 0。主会话额外发现：函数内 0x5d79f5 / 0x5d7a20 有 mov edi,0x7eed20，说明函数确实持有虚表指针到 edi，但 call [edx+4] 用 edx 而非 edi，二者不同源 —— 进一步支撑 H2。
- 全语料 0x7eed20 引用 13 条、0x7eed24 引用 0 条、0x7eed21/0x7eed23 各 0。正控 0x5d8713 c70620ed7e00 命中，反控相邻字节 0。
- A 卡 85 个直接 call 目标中无一函数体含 ff5204/ff5104/ff5004（间接 call [reg+4]）。

B 卡复算（slot1 = 0x5d8550）：
- 函数体入口 0x5d8550，有**两个** ret：0x5d8583 ret 4（true 出口）与 0x5d858b ret 4（false 出口）。首个 ret 定界在 0x5d8583 会漏掉 false 分支 0x5d8586..0x5d858b；B 卡报告写 26 条指令/首 ret 0x5d8583，但其语义叙述引用了 0x5d8588，说明 PE 字节侧看到了完整分支。审计 P4 标记此为口径差异，不影响 operator== 语义结论。
- 函数体关键指令：0x5d8552 mov esi,[ecx+8]（this Count）、0x5d8556 mov edi,[esp+0x10]（参数对象）、0x5d855a cmp esi,[edi+8]（Count 比较）、0x5d855d jne false、0x5d8565 mov eax,[ecx+4]（this Items）、0x5d8568 mov ecx,[edi+4]（arg Items）、0x5d856b sub ecx,eax（字节跨度）、0x5d856d/0x5d856f 逐元素取 4 字节、0x5d8572 cmp edi,ebx、0x5d8574 jne false、0x5d8580 mov al,1 / 0x5d8583 ret 4（true）、0x5d8588 xor al,al / 0x5d858b ret 4（false）。
- 直接 call 0 条、间接 call 0 条、+0x28 访问 0 条（读和写都没有）。allocator 集合 {0x7c8e17,0x7c9442,0x7c8b3d} 命中 0。symbols.json 无 new/alloc/malloc/operator 命名，也无这些地址的字面量。
- 与 0x5d79d0 所在函数前缀 LCS/min_len = 0.1538（B 卡报），非同一实现。
- 语义裁决：0x5d8550 = 两个 DynamicVectorClass<MultiplayerGameMode> 对象的相等比较（operator==），比较 Count 与逐元素 4 字节值，ret 4 stdcall。这是 R297 以来七槽函数首次确定的函数体语义，且明确排除了"slot1 是元素工厂/分配器"的候选解释。

## 3 净结论

- A 卡 H2 成立：edx 静态不可收敛到唯一虚表对象，[edx+4] 无法解析为唯一函数地址。已排除"函数内有虚表立即数直接赋 edx"的解释；仍缺运行期 ecx 对象身份或跨函数传播证据。
- B 卡 H2 成立但产出正向新事实：slot1 0x5d8550 不是分配器/工厂，而是容器相等比较 operator==。这从被调函数体侧独立排除"slot1 就是 0x5d79d0 间接目标"的候选。
- 两卡交叉一致：call [edx+4] 的目标既不能从调用者 edx 静态收敛，也不能从 slot1 函数体定性为工厂；下次若要追目标，应转向 RTTI/COL 0x806f28 的其他槽或动态取证（留 win-main），静态侧当前证据已排除主要候选。

## 4 纪律

全程只读 insn.tsv 与 PE 小窗口（6 个 <=32 字节窗口），未对 .text 开 detail=True 全段反汇编；无后台孤儿进程。所有数字先实测再填，产物四文件反引号 0、CR 0。

## 5 审计状态

1110 deepseek/audit 20/50 轮（13.87 分 [OVERTIME]，结果于 P6 截断）：已交付 P1..P5 与 P6 前半，结论须由主会话逐条复算后采纳。主会话复算采纳以下订正（均强化而非推翻本轮裁决）：

- P1/T5 指标缺陷：A 卡 T5 的 edxwrites 列实为"操作数文本含 edx"计数，非写入计数。复算 0x52ace0 函数体 40 条中文本含 edx 14 / 目的为 edx 仅 1；0x5256f0 函数体 75 条中 12 / 6。cardA.py:268 的筛选条件把出现即计入。此缺陷影响 A 卡 T5 的 callee edxwrites 指标，不影响 T2 主函数 edx 源结论（0x5d79be mov edx,[ecx] 仍为 call 前最后写）。
- P3 传播链补强：A 卡 T3 把内存操作数 [ecx] 当寄存器名匹配前驱定义，得 depth1 NO_DEFINITION_FOR_dword ptr [ecx] 是算法缺陷。主会话复算可再推进两层且逐条有据：0x5d79b5 mov ecx,[esp+0x78] 定义 ecx；其绝对栈槽 -0x260 在本函数内仅由 0x5d786c push edx 写过一次；该 edx 来自 0x5d7864 lea edx,[esp+0x58]，其后 0x5d786d call 0x7b5230 构造栈上临时对象，vptr 由被调方写入，本函数内不可静态定值。故 H2 成立理由更精确：不是"无定义"，而是"定义落在被调 0x7b5230 写入的栈对象 vptr"。
- P4 函数边界口径：0x5d8550 真实函数体 0x5d8550..0x5d858b 共 31 条（含 false 分支 0x5d8586..0x5d858b），B 卡 T1 用首个 ret 0x5d8583 得 26 条属定界口径；B 卡 T5 的 capstone 清单已覆盖全部分支，语义段引用 0x5d8588，内容未丢。call 0 条、+0x28 访问 0 条复算一致。
- P5 相似度论证不足：LCS=4 / ratio=0.1538 精确复算，但匹配的 4 个 token 为 push ebx / push esi / push edi / xor edx,edx，全是编译器固定序言与清零样板，信息量为零；阈值 0.8 未在卡面披露。该数值不构成"非同一实现"的有效证据，但"slot1 非工厂"由函数体无 call / 无 allocator / 无 +0x28 独立成立，不依赖相似度。

P6..P8 审计因结果于 P6 中途截断未交付，以主会话 PE 字节复算与 H2 裁决为准。已知待审计口径差异（A 卡 edx 写 10 vs 主会话 operand-first 18、函数边界 0x5d7589/479 vs 0x5d7590/472、B 卡首 ret 漏 false 分支）经复算均不影响裁决。审计 OVERTIME 如实记录，无后台孤儿。
