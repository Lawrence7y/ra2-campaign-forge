# 卡 R293AJ-B · 静态本体：三处 this+0x5518 兄弟 vptr 写的独立解释检验

## 角色
执行员（exec），只读静态取证。不得启动 gamemd.exe，不得动态采样，不得整段 detail 反汇编（全段线性扫描只能用 disasm_lite 或不超过 64KB 分块，仅单点窗口开 detail），不得修改仓库既有文件。所有产物只写 _r293/r293aj/cardB/。用一次性 python3 here-doc 完成检索、统计、校验、正反控，禁止逐条单点命令磨轮次。申请 80 轮。

## 输入
- EXE ra2bench/gamemd.exe，ImageBase 0x400000。
- 指令表 _r281_lead/insn.tsv（每行 地址 TAB 裸字节 TAB 助记 TAB 操作数，按 VA 升序）。
- 上轮证据 _r293/r293ai/EVIDENCE_R293AI.md。已知 imm32 5c197e00 四处写（0x40d1bc 写 [0x884d00]，0x40d29b [ebx+0x5518]，0x5bda68 [esi+0x5518]，0x5be0b4 [ebp+0x5518]）；64197e00 四处写（0x40d1b2 写 [0x87f7e8]，0x40d295 [ebx]，0x5bda4a [esi]，0x5be0ad [ebp]）。三处 this 写伴随 0x7e195c 与 0x7e1964。不得照抄，必须独立复算。

## 待答问题与区分观察
问题一：三处 this 首字段写 0x7e1964 与 this+0x5518 写 0x7e195c，是同一对象的双 vptr 初始化，还是两个无关对象被同一构造函数误关联？
区分观察：对 0x40d295/0x40d29b、0x5bda4a/0x5bda68、0x5be0ad/0x5be0b4 各自函数入口至写点逐条重放寄存器来源，确认 this（ebx/esi/ebp）是否同一个对象、两段写之间是否有寄存器改指向、是否有中间 call 改变对象。若同一对象且连续写，记录每处函数入口地址、写点裸字节、this 来源链、两条写的地址差；若无法证明同一对象，明确标注静态不可闭合。
问题二：这三个函数是否各自有直接调用者，调用者是否提供对象指针作为 ecx，是否能与 0x42d170 的 18 个已知 caller（ecx=0x87e8b8）区分？
区分观察：对三个函数入口扫描 TSV 中 E8 rel32 直接调用，回算目标并列出调用者；对每个调用者看 call 前最近 ecx 写者是否为 mov ecx,imm 及 imm 值。若出现 ecx=0x87e8b8，记录是否说明与 0x42d170 同对象族；若出现其他 imm 或 caller-provided，分别统计。禁止把 imm 地址定名为运行期对象类型。

## 任务（一次命令产出全部）
1. 复算 EXE 与 TSV 的 SHA256、TSV 行数；用 pefile 输出段表；独立扫描 imm32 5c197e00 与 64197e00 的全部字节出现位置（按 TSV 裸字节中的 imm32 子串匹配），输出 8 处地址、指令边界、裸字节、操作数；剔除落在指令中间的伪命中（如 0x40d1bf），保留 TSV 指令边界命中。
2. 对 0x40d295/0x40d29b、0x5bda4a/0x5bda68、0x5be0ad/0x5be0b4 三组写点，从所在函数入口（用 TSV 地址间隔与 ret/nop 粗估，标注 ROUGH ONLY）重放到写点，输出逐条 TSV 指令、裸字节、寄存器来源、两组写地址差。识别 this 来源（函数入口 ecx、栈出参、全局装载）。
3. 对三个函数入口（从写点回溯得到的入口，必须输出具体地址），一次流式扫描 TSV E8 rel32 找到所有直接调用者；输出每个调用者地址、E8 裸字节、回算目标、call 前最近 ecx 定义（mov ecx,imm 的 imm 值、mov ecx,[reg]、其他）、caller-provided 计数。
4. 对三个函数体中两组写点之间的区域，统计是否有 call（E8/FF）、ret、对 [reg+0x5518] 或 this 首字段的其它读写；若两写之间无改指向，记为同一 this 连续写候选；若有改指向，给出具体地址与字节。
5. 独立复算 [reg+0x5518] 全部 TSV 操作数引用（8 处），逐条归类为写 0x7e195c / 写 0x7e1fbc、0x7edfac、0x7f108c / lea；核对 divmod(0x5518,0x84) 商 0xa5 余 0x4，说明 0x5518 与 0x42d204 的 0x84 不是同一字段。不得把 [obj+0x5518] 定名为任何运行期字段名。
6. 正反控：正控至少 8 条（两个 SHA256、TSV 行数、PE 段表、8 处 imm32 写 TSV/raw 双路、三组写地址差、三组 this 来源链、直接 caller 窗口、8 处 0x5518 引用）；负控至少 4 条（0x40d1bf 非指令边界、0x7e195d 非槽起始、0x87f7e9 非指令边界、0x5518 与 0x84 非同字段）。
7. 写出 _r293/r293aj/cardB/report.txt（完整证据）与 summary.json（结构化：每条任务 key、数字、正反控 PASS/FAIL、未决项）。最后一行 DONE。禁止预估数字，所有数字实测。

## 纪律
只读，不改任何仓库文件；不启动 EXE；不做整段 detail；无孤儿进程；一次性 python3 here-doc 产出全部证据。
