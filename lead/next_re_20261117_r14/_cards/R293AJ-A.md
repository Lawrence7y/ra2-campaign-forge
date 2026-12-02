# 卡 R293AJ-A · 静态本体：0x7e195c 扩展槽 14 目标的直接调用者与对象初始化

## 角色
执行员（exec），只读静态取证。不得启动 gamemd.exe，不得动态采样，不得整段 detail 反汇编（全段线性扫描只能用 disasm_lite 或不超过 64KB 分块，仅单点窗口开 detail），不得修改仓库既有文件。所有产物只写 _r293/r293aj/cardA/。用一次性 python3 here-doc 完成检索、统计、校验、正反控，禁止逐条单点命令磨轮次。申请 80 轮。

## 输入
- EXE ra2bench/gamemd.exe，ImageBase 0x400000。
- 指令表 _r281_lead/insn.tsv（每行 地址 TAB 裸字节 TAB 助记 TAB 操作数，按 VA 升序，首列无 0x 前缀）。
- 上轮证据 _r293/r293ai/EVIDENCE_R293AI.md。已知 0x7e195c 起 32 dword 表中 slot18..31 共 14 个扩展 .text 目标，地址表如下（slot: 槽地址 -> 目标）：18 0x7e19a4 -> 0x6d0a20；19 0x7e19a8 -> 0x4f45b0；20 0x7e19ac -> 0x5bda80；21 0x7e19b0 -> 0x5bdc80；22 0x7e19b4 -> 0x5bdaa0；23 0x7e19b8 -> 0x5bdab0；24 0x7e19bc -> 0x565aa0；25 0x7e19c0 -> 0x565b00；26 0x7e19c4 -> 0x565bc0；27 0x7e19c8 -> 0x577920；28 0x7e19cc -> 0x693060；29 0x7e19d0 -> 0x56bbe0；30 0x7e19d4 -> 0x653f50；31 0x7e19d8 -> 0x654490。
- 已知 0x7e195c 通过 imm32 5c197e00 四处写：0x40d1bc 写全局 [0x884d00]，0x40d29b/0x5bda68/0x5be0b4 写 [this+0x5518]。不得照抄，必须独立复算 SHA256 与关键锚点。

## 待答问题与区分观察
问题一：14 个扩展目标中，哪些在静态二进制中有直接 call/jmp 调用者？这些直接调用者是否可归属到某个对象初始化点？
区分观察：对 14 个目标逐一扫描 TSV 的 E8 rel32 与 E9 rel32，按小端回算目标地址；若目标处 TSV 有行且回算命中，记录调用者地址、机器码、栈参数 push 序列与最近 ecx 写者。若 call 前最近 ecx 写者是 mov ecx,imm，记录 imm 与段；若来自 mov ecx,[reg] 或 caller-provided，明确标注静态不可闭合。只固化地址、字节、交叉引用，不把启发式语义当事实。
问题二：14 个扩展目标中哪些没有直接调用者，是否可能是经 0x7e195c 表的虚调用目标？
区分观察：对零直接调用者的目标，单独在其附近扫描 TSV 形如 ff 5x disp8/ff 9x disp32 的寄存器间接 call，看目标地址是否可能通过 disp 对应到 0x7e195c 槽序号；由于 disp 是对象字段偏移而非表索引，只有能与已知对象初始化写同槽且字节自洽时才记为候选，不能把任意小 disp 当命中。

## 任务（一次命令产出全部）
1. 复算 EXE 与 TSV 的 SHA256、TSV 行数；用 pefile 输出 ImageBase 与 .text/.rdata/.data 段 VA、raw 偏移、SizeOfRawData，确认 14 目标在 .text 且 0x7e195c 在 .rdata raw 0x3e195c。
2. 独立从 raw 0x3e195c 读 128 字节解 32 dword，核对 slot18..31 与上表逐一相等；输出 14 目标每个的 TSV 首 3 条指令与 raw 前 12 字节。
3. 一次流式扫描 TSV 全部行，对每行裸字节若以 e8 或 e9 开头则小端回算目标，收集目标在 14 集合的直接引用，输出每个目标的调用者数、逐条调用者地址/字节/E8 或 E9/回算目标。正控用已知 0x4f42f0 的 E8 计数 113 为主会话历史值参照，不必等于本次目标数；负控用 0x7e195c 槽地址本身不应被 E8 直接目标命中。
4. 对每个有直接 E8 调用者的目标，输出调用者前 6 条 TSV 指令，识别 call 前最近 ecx 定义（b8..bf 的 mov reg,imm、8b 的 mov reg,[reg]、其他），统计 imm 分布与 caller-provided 数；同时检查该调用者函数内是否出现 imm32 5c197e00 或 64197e00 写，写链候选需给出地址和裸字节。
5. 对 14 目标逐条扫描 TSV，输出每个目标所在函数中是否有 ret、是否有 call、是否有 mov [reg+disp]、是否有对全局 0x884d00/0x87f7e8 的字面引用；函数边界用 TSV 相邻地址间隔粗估，明确标注 ROUGH ONLY。禁止给函数定名。
6. 正反控：正控至少 8 条（两个 SHA256、TSV 行数、PE 段表、14 dword 表、至少 3 个目标 TSV/raw 双路、E8 rel32 回算自检、imm32 写链锚点、caller 窗口字节）；负控至少 4 条（0x7e195d 非槽起始、0x7e19a5 非指令边界、0x7e195c 不是 E8 目标、0x884d01 零引用）。
7. 写出 _r293/r293aj/cardA/report.txt（完整证据）与 summary.json（结构化：每条任务 key、数字、正反控 PASS/FAIL、未决项）。最后一行 DONE。禁止预估数字，所有数字实测。

## 纪律
只读，不改任何仓库文件；不启动 EXE；不做整段 detail；无孤儿进程；一次性 python3 here-doc 产出全部证据。
