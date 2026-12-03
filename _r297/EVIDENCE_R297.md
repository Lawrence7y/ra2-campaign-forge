# R297 静态本体证据 — 0xabfda0 容器元素构造链与七槽虚表调用链

## 0 开局问题与判据

承接 R295/R296：容器 0xabfda0 读侧闭合、+0x28 静态写站点 0，但元素构造/初始化链从未静态定位。本轮两问：

1. 能否静态定位向 0xabfda0 容器写元素指针/构造元素的路径，并沿该路径发现 +0x28 字段写？H1 有可证写站点；H2 只有容器头/缓冲写，+0x28 仍无写。
2. 虚表 0x7eed20 七槽函数各自能否从静态证据定语义与调用者来源？H1 至少一槽有唯一语义且 >=2 调用者 ecx 同源；H2 只能给地址+字节。

## 1 子代理交付

- #1104 hy4flash-free/exec，卡 r297-a-container-ctor，申请 80 轮，实跑 33 轮（8.42 分，[OVERTIME]），交付 _r297/cardA.py（269 行，sha b3bb2bf8）与 cardA.txt（281 行，sha dcf05f90）。裁决 H2_by_strict_criterion。
- #1105 hy4flash-free/exec，卡 r297-b-vtable-callgraph，申请 80 轮，实跑 35 轮（3.77 分），交付 _r297/cardB.py（362 行，sha 784bc5ee）与 cardB.txt（220 行，sha ca48759a）。裁决 H2。
- #1106 deepseek/audit，卡 r297-c-audit，50 轮上限，后台回收中（见第 5 节状态）。

## 2 主会话独立复算（全部实测，不采信卡报告原文）

语料 sha 3677ef4c（1392706 行），gamemd.exe sha 73201cc0，symbols.json sha 4446f4f6。产物四文件反引号 0、CR 0。

A 卡容器头引用复算：abfda0=29 / abfda4=22 / abfdb0=29 / abfdb4=18，合计 98，与卡一致。正控 0x5d5ec7 = a1a4fdab00 mov eax,[0xabfda4] 命中为读。反控操作数口径 0x83efd0=6（六处 push 0x83efd0：0x697f31/0x698413/0x698fa6/0x6991b1/0x699822/0x69a62b），0x83efcf=0 / 0x83efd1=0；主会话整行子串口径得 8 是两条 call 目标字节误命中（call 0x4cade0 编码 e83efd0800、call 0x6ba140 编码 e83efd0e00），卡面操作数口径正确。

元素构造链（insn.tsv 原文与 PE 字节双重核对）：
- 0x5d79d0 ff5204 call dword ptr [edx+4] —— 间接调用，疑似元素工厂/分配器，静态不可解析目标。
- 0x5d7b44 a1a4fdab00 mov eax,[0xabfda4] 取 Items 指针。
- 0x5d7b4d 8910 mov [eax],edx —— 元素指针写回 Items[0]。
- 0x5d7b3c / 0x5d7bff e8... call 0x7ca090 —— Items 平移（memmove-like）。
- 0x5d7bec 8b0da4fdab00 mov ecx,[0xabfda4]；0x5d7bf5 lea eax,[ecx+eax*4] 计算元素槽地址。
- 0x5d7c10 8954b004 mov [eax+esi*4+4],edx —— 写元素第二字段。
- 0x5d7c14 ff05b0fdab00 inc dword ptr [0xabfdb0] —— Count 自增。

容量/对象初始化链：
- 0x5d7d03 b9a0fdab00 mov ecx,0xabfda0；0x5d7d08 call 0x5d86d0。
- 0x5d86d0 函数体 27 条：0x5d86d9 c7460400000000 mov [esi+4],0（Items 清 0）；0x5d86eb c70640ed7e00 mov [esi],0x7eed40（写另一 vtable）；0x5d8713 mov [esi],0x7eed20（写回主 vtable）；0x5d8719 mov [esi+0x14],0xa（容量 10）；0x5d8720 mov [esi+0x10],0（Count 清 0）；0x5d872a ret 8。0x5d8704 call 0x7c8e17 → 0x7c9442，分配器风格 thunk，symbols.json 无函数级 new 命名。

+0x28 读侧（比较，非写）：0x5d7a7e 8b4a28 mov ecx,[edx+0x28]；0x5d7a85 3b4a28 cmp ecx,[edx+0x28]；0x5d5fe6 394828 cmp [eax+0x28],ecx。元素构造链全段 +0x28 写 0。

B 卡七槽复算：指令数 24/26/67/19/17/5/4，与主会话首个 ret 定界复算一致（7/7 PASS）。直接 call 目标仅 0x7c8b3d / 0x7c8e17，非已知类/RTTI。全语料 94776 条 call / 68135 条可解析直接目标中，七槽直接调用者均为 0（纯虚表间接调用）。PE 原始字节 7/7 与 insn.tsv 逐条一致。正控 0x5d5fe6 判为 read；反控七个随机同尺寸函数 +0x28 写 0。

PE 虚表全槽（0x7eed1c 起 32 字节）：286f800000895d0050855d0030875d0010815d00e0875d0040815d0060815d00，小端解析 -1 槽 0x806f28（DynamicVectorClass<MultiplayerGameMode> COL），七槽 0x5d8900/0x5d8550/0x5d8730/0x5d8110/0x5d87e0/0x5d8140/0x5d8160，与上游锚点一致。

## 3 净结论

- 首次静态证明 0xabfda0 容器有确定性写：45 处容器头写（Items/Count/Capacity/vtable）、元素槽写链（0x5d7b4d / 0x5d7c10）、Count 自增（0x5d7c14）、对象初始化函数 0x5d86d0（vtable 0x7eed40、Items、Count、Capacity、allocator thunk）。推翻此前“静态看不到容器写”的认知。
- 但 +0x28 字段写站点仍为 0：构造链旁只有 +0x28 读/比较（0x5d7a7e / 0x5d7a85 / 0x5d5fe6）。裁决 H2_by_strict_criterion：不是“必无写”，而是“静态当前不可证”。
- 七槽虚表函数无静态直接调用者（经虚表间接调用），无唯一可证语义，ecx 来源不可回溯；裁决 H2。
- 仍缺证据：解析 0x5d79d0 间接调用 [edx+4] 的目标、运行期 new 返回值、一条带确定 [reg+0x28] 写的 callee、虚表间接调用点静态解析。

## 4 纪律

全程只读 insn.tsv 与 PE 小窗口（70 个 16 字节窗口 + 虚表 32 字节），未对 .text 开 detail=True 全段反汇编；无后台孤儿进程。所有数字先实测再填，产物四文件反引号 0、CR 0。

## 5 审计状态

#1106 deepseek 审计卡后台回收中，结论须由主会话逐条复算后方可采纳；若 OVERTIME 未交付，以主会话复算为准。
