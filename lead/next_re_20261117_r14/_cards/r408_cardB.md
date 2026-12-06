# Card B · R408 · 0x408610 fmt 分支 [ebx+0x10]/[ebx+4] 初值来源字节实证

你是 t628 本机 R17 静态逆向执行员。只读反汇编与交叉引用，禁止启动 gamemd.exe；禁止元审计追查 harness/re-tool/re_guardian 源码或历史轮次取消原因。所有数字先实测再填，禁止预估。严格遵守防 OOM：绝不对整段 .text 开 detail=True 一次性 disasm；全段线性只用 disasm_lite 或 <=64KB 分块流式；仅命中地址单独开 detail=True。

背景（已由 R406/R407 实证，需你独立复算而非照抄）：0x408610 是 RIFF/WAVE fmt 分支解析器；0x4086cd push 0x12 / 0x4086cf call 0x7c9430 / 0x4086d4 mov esi,eax 确立 18 字节 WAVEFORMATEX 缓冲；0x408795 mov eax,[esi+8] → 0x408798 mov [ebx+0x14],eax；0x40876a 与 0x408789 两处写 [ebx+0x10]；0x4087a1 mov edx,[esi+4] 后 0x4087b0 mov ecx,[ebx+4] 改写；0x4087b3/0x4087bb cmp ecx,1/2 与 0x4087c0 sar eax,2 条件来自 [ebx+4]；0x4087b6 imul 链写 [ebx+0x14]。R407 报告 894310 窗口内 894314 字节序列出现 3 处写。

目标问题：把 0x408610 入口到 0x4087c3 当作一个数据流图，回答两个可区分问题：(1) [ebx+0x10] 的初值来自哪里，0x40876a 与 0x408789 两次写入各在什么 fmt 分支条件下，是否互斥；(2) [ebx+4] 在 0x4087b0 读取之前，入口到 0x4087b0 之间哪些地址写过它，写入值是 WAVEFORMATEX 字段派生的整数还是指针。

候选解释（用观察区分，禁止猜符号名）：
- H1：[ebx+0x10] 由 fmt 分支二选一写入（两处互斥，分别对应 wFormatTag==1 与 ==2 之类），源值是 WAVEFORMATEX 字段的整数派生；证据应为两条分支各有独立 cmp/test 跳转条件汇合到 0x4087b6。
- H2：两处写 [ebx+0x10] 顺序覆盖、不互斥，后者恒覆盖前者；证据应为二者在同一基本块或前者所在分支必然流向后者。
- H3：[ebx+0x10] 写值为指针（来自 HeapAlloc 返回或 IStream vtable），不是整数；证据应为写源寄存器来自 call 0x7c9430/eax 或 [vtable]。
- H4：[ebx+4] 是 WAVEFORMATEX 字段（如 nChannels/wBitsPerSample）的整数派生；证据应为写入源是 [esi+imm] 且后续 cmp ecx,1/2 与该字段语义一致。
- H5：[ebx+4] 是指针或对象字段，cmp ecx,1/2 实为标记位判断；证据应为写源来自 vtable/HeapAlloc 返回。

能区分的关键观察：0x408610 入口至 0x4087c3 全量线性反汇编中，(a) 所有写 [ebx+0x10] 与 [ebx+4] 的指令地址及所在基本块边界（跳转目标集合），(b) 每个写入点的源操作数来自哪个寄存器/内存，(c) 0x40876a 到 0x408789 之间是否存在无条件跳转或条件跳转决定互斥，(d) 0x4087b0 前 [ebx+4] 的所有写入是否仅有 WAVEFORMATEX 字段派生。

产物目录：/home/t628/projects/ra2-campaign-forge/_r408/cardb/
输出文件：evidence.json、facts.md、commands.log，脚本同目录（如 trace_408610.py）。

一次取证纪律：用一条 python3 命令输出全部证据。建议：pefile 取 .text 范围；capstone 从 0x408610 到 0x4087d0 线性反汇编（小窗口，detail=True 允许），列全部指令地址+字节+助记符；自动归类所有写 [ebx+0x10]/[ebx+4]/[esi+imm] 的指令；用跳转目标集合划分基本块并标注 0x40876a 与 0x408789 的块归属与可达关系；对 0x7c9430 返回 eax 与 [esi+imm] 做数据流标记（写死规则：mov reg,[esi+imm] 标 WAVE 字段，mov reg,eax after call 0x7c9430 标 HEAP_PTR）；统计 894310 与 894314 字节序列在 .text 的全段命中数（disasm_lite 或 bytes.find 均可）。正反控：正控为 0x4087b0 字节应为 8b 4b 04（mov ecx,[ebx+4]）；反控为按同样规则扫描 0x408610 入口前 0x20 字节，不应出现写 [ebx+0x10]。

必须交付：H1/H2/H3 之一加 H4/H5 之一，给出最关键证据（地址+字节+写入源+基本块关系+sha256），列已排除解释与仍缺证据。数字实测，禁止预估。请求约 80 轮，取得可复算结果即交付。
