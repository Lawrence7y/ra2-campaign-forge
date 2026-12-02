# R293AJ 静态本体取证证据

轮次：R293 压缩接力第 AJ 段
问题一：0x7e195c 表 slot18..31 这 14 个扩展目标，哪些有静态直接调用者？这些调用者属于哪个对象族？
区分观察：一次流式扫 TSV 全部 E8/E9 rel32，按小端回算目标并对 14 集合计数；对每个命中 caller 取 call 前最多 10 条指令看最近 ecx 定义。结果：8 个目标有直接 E8 调用者（41 条）、6 个为 0；41 条最近 ecx 定义全部为 b9e8f78700 即 mov ecx,0x87f7e8，E9=0。直接调用路径不经过 0x7e195c 写链点；6 个零直接引用目标只能作为间接分派候选，disp 是对象字段偏移非表索引，静态不可闭合。

问题二：三处 this 首字段写 0x7e1964 与 this+0x5518 写 0x7e195c，是同一对象的双 vptr 初始化，还是两个无关对象被误关联？
区分观察：对 0x40d295/0x40d29b、0x5bda4a/0x5bda68、0x5be0ad/0x5be0b4 三组写点回溯寄存器来源并检查两写之间是否改指向。结果：三组 this 均来自函数入口 ecx（存 ebx/esi/ebp）；严格两写之间 esi/ebx/ebp 均未重定义、无 call/ret；G2 之间有 4 条对同一 this 其它字段 [esi+0x555c/0x5560/0x5564/0x5568] 的清零写（audit 订正，cardB 报告标签写为空是文字瑕疵），非改指向。三入口直接 E8 caller 数为 0/1/1，后两者 caller 0x40d195/0x67e870 的 ecx 均为 0x87f7e8；与 0x42d170 的 18 个 ecx=0x87e8b8 caller 形态可区分。结论：三组均为同一 this 连续双 vptr 写候选，不是两个无关对象误关联。

## 权威输入
- gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476。
- _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行，ImageBase 0x400000。
- 段表：.text VA 0x401000 / raw 0x1000 / size 0x3e0000；.rdata VA 0x7e1000 / raw 0x3e1000 / size 0x31000；.data VA 0x812000 / raw 0x412000 / size 0x6c000。
- 全程只读 TSV 单次流式扫描与单点 raw 窗口，未对 .text 整段 detail 反汇编，未启动 gamemd.exe。

## 一、14 扩展槽直接交叉引用（主会话独立复算）
raw 0x3e195c 起 128 字节解 32 dword，slot18..31：18 0x6d0a20、19 0x4f45b0、20 0x5bda80、21 0x5bdc80、22 0x5bdaa0、23 0x5bdab0、24 0x565aa0、25 0x565b00、26 0x565bc0、27 0x577920、28 0x693060、29 0x56bbe0、30 0x653f50、31 0x654490，与 R293AI 全等。

E8/E9 rel32 回算直接引用计数（E9=0）：
- 0x5bda80=12、0x5bdc80=11、0x654490=8、0x565b00=3、0x5bdaa0=2、0x577920=2、0x653f50=2、0x56bbe0=1。
- 0：0x6d0a20、0x4f45b0、0x5bdab0、0x565aa0、0x565bc0、0x693060。
- 合计 41 条，逐条最近 ecx 定义均为 b9e8f78700 mov ecx,0x87f7e8（imm=41，caller-provided=0）。
- 负控：0x7e195c 本身不是任何 E8 直接目标；0x884d01 字面操作数引用 0（raw 中 0x6fd228 的 8a884d010000 是 modrm+disp 巧合）。

## 二、三处双 vptr 写与对象族
imm32 5c197e00 与 64197e00 各 4 处 TSV 指令边界命中、raw 字节命中 4 处完全一致：
- 0x40d1b2 c705e8f7870064197e00 写全局 [0x87f7e8]=0x7e1964；0x40d1bc c705004d88005c197e00 写全局 [0x884d00]=0x7e195c，相距 0xa。
- 0x40d295 c70364197e00 写 [ebx]=0x7e1964，0x40d29b c783185500005c197e00 写 [ebx+0x5518]=0x7e195c，差 0x6；入口 0x40d290，this 链 0x40d291 8bd9 mov ebx,ecx。
- 0x5bda4a c70664197e00 写 [esi]=0x7e1964，0x5bda68 c786185500005c197e00 写 [esi+0x5518]=0x7e195c，差 0x1e；入口 0x5bda40，this 链 0x5bda41 8bf1 mov esi,ecx。两写严格之间 4 条：0x5bda50 [esi+0x555c] byte、0x5bda56/5c/62 [esi+0x5560/0x5564/0x5568] dword 清零写，无 call/ret、无 esi 重定义；0x5bda43 call 0x692290 位于第一写之前。
- 0x5be0ad c7450064197e00 写 [ebp]=0x7e1964，0x5be0b4 c785185500005c197e00 写 [ebp+0x5518]=0x7e195c，差 0x7；entry 0x5bdf70 ROUGH ONLY，this 来源 ebp，两写之间无 call/ret。

三入口 E8 直接 caller：0x40d290=0、0x5bda40=1（0x40d195 e8a6081b00，最近 ecx b9e8f78700）、0x5bdf70=1（0x67e870 e8fbf6f3ff，最近 ecx b9e8f78700）。0x42d170 直接 caller=18，全部 ecx=0x87e8b8（其中 0x587e84/0x587f0a/0x587f7a/0x587ff2 需 10 条窗口才可见，cardA 6 条窗口在本项无损，audit C5 距离直方图最大 4）。0x87f7e8 与 0x87e8b8 是不同 imm，形态可区分。禁止把 imm 定名为运行期对象类型。

[reg+0x5518] 操作数引用恰 8 处：3 写 0x7e195c、3 写 0x7e1fbc/0x7edfac/0x7f108c、2 lea（0x6cfe30/0x6d0239）。divmod(0x5518,0x84)=(0xa5,0x4)。订正推理：0x42d204 实测 ff9284000000 call dword ptr [edx+0x84]，0x84 是虚表槽disp（vptr slot），与 0x5518 对象字段偏移不是同一类操作数，不能用 divmod 余数论证非同字段；结论“非同一字段”成立，理由以操作数形态为准。禁止把 [obj+0x5518] 定名为任何运行期字段名。

## 三、正反控与复算
- 主会话 _r293/r293aj/lead_recalc.py：43 PASS/0 FAIL，覆盖两个 SHA256、TSV 行数、PE 段表、raw128、slot1、slot18..31、14 目标直接引用计数与总数、E9=0、41 个 caller 的 ecx 分布、8 处 imm32 写、三组写差与两写之间 call/ret、三入口直接 caller 数、0x42d170 18 基线、8 处 0x5518 引用、divmod、负控。
- free 卡 1272（R293AJ-A）申请 80 轮实跑 16 轮无 OVERTIME；free 卡 1273（R293AJ-B）申请 80 轮实跑 23 轮 [OVERTIME 8.6' vs 8.0']。审计 1274 申请 50 轮实跑 26 轮 [OVERTIME 14.18' vs 8.0']；C2/C3/C4/C5/C6/C7/C9/C10 CONFIRMED，C1/C8/C11 PARTIAL 均为报告文字瑕疵，经主会话复算不影响核心结论。
- 审计订正（已由主会话独立复算采纳）：cardB report 行 66 写 0x5bdf70 的 prev ret 为 0x5bdf2a，实际最近 ret 是 0x5bdf67（中间夹 0x5bdf30/0x5bdf50 两函数）；行 218/224/229「其它[this]/[this+0x5518]读写=[]」标签与 G2 的 4 条 [esi+偏移] 写冲突，正确应为「其它 [this+偏移] 写=4、目标 this/[this+0x5518] 写=0」；行 297「两写之间 5 条」应为 4 条；cardB summary.json 缺 final_line / family 键。这些为子代理报告文字瑕疵，不改结论，已在本证据中订正。

## 四、子代理交付与轮次
- 免费执行卡 A，任务 1272，申请 80 轮实跑 16 轮，无 OVERTIME；_r293/r293aj/cardA/report.txt（625 行）+ summary.json；直接引用 41 与 ecx=0x87f7e8 全量分布。
- 免费执行卡 B，任务 1273，申请 80 轮实跑 23 轮，[OVERTIME 8.6' vs 8.0']；_r293/r293aj/cardB/report.txt + summary.json；三处双 vptr 写同 this 链与 0/1/1 直接 caller；correction_note 已自修正入口 0x40d195。
- 跨家族审计卡，任务 1274，申请 50 轮实跑 26 轮，[OVERTIME 14.18' vs 8.0']；_r293/r293aj/audit/report.txt（201 行）+ report.json；全部结论经主会话复算。
- 所有子代理未启动 gamemd.exe、未动态采样、未整段 detail，无孤儿进程。

## 五、未取得项
- 6 个零直接引用目标是否经 0x7e195c 表间接分派、[obj+0x5518] 运行期对象类型与字段名、0x87f7e8/0x87e8b8 全局对象运行期语义：须 win-main 动态取证，静态只固化地址字节交叉引用。
- 次优先门禁 C7/C11、当前版盲区判据；台账 F23/F35/F24/F29 未收口，coverage.tsv/function_atlas.tsv 不可读禁止预估回填，86.19% 原值维持。
