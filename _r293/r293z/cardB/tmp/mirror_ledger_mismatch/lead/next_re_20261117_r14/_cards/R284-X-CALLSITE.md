# R284-X · 执行卡（hy4flash-free/exec），0x413d20 的 5 处调用点的对象状态与 0x41b430 的 esi 保护

角色：exec（执行取证）。只写你自己的产物文件，禁止修改 R14_COMMON / LEAD_LOCK / GOAL_THREE_TARGETS / STATUS_BOARD / BOARD_ARCHIVE / FACT_INDEX，禁止派发子代理，禁止运行 gamemd.exe。80 轮配额。一次取证纪律：每条命令尽量一次输出全部证据，禁止把一个事实拆成多次单点命令。

## 待回答的问题
R283 已实证：视图连装块（0x413d20 / 0x414080 / 0x41b430 三函数）装载同一张 1728 视图虚表 0x7e2250 与同一批 mdisp=0 主视图，其中 0x41b430 的 5 条装载被 test esi,esi（0x41b4d1 85 f6）+ je 0x41b505（0x41b4d3 74 30）保护，esi==0 时整块跳过。本轮要回答：这 5 处调用者传入了什么对象、esi 在那里是什么，以及 esi==0 时跳过是否等价于跳过该对象的主视图装载（即保护是不是针对空 this 指针）。

## 环境
- 镜像（只读）：/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- 共享读取器：/home/t628/projects/ra2-campaign-forge/_r279/common.py，提供 B（bytes）、SECS、TIVFT=0x7f9594、sec_of(va)->(段名, 文件偏移)、dw(va)、raw_span(段名)。注意 .data 的 vsize 大于 raw，raw 外的地址不可读，sec_of 返回偏移 None 时必须放弃该地址。
- 库：python3 + capstone（X86_OP_IMM 是 2、X86_OP_MEM 是 3，显式 from capstone.x86 import）。
- 防 OOM 硬红线：严禁整段 .text（0x3df38d 字节）一次性 md.disasm(detail=True)。用 disasm_lite 或不超过 64KB 的分块；只对命中的少数地址单独开 detail=True。后台命令必须带 timeout。

## 已实测起点事实（直接引用，不要另立一套）
- 调用 0x413d20 的 5 处 rel32 起点（首字节均 e8）：0x41b1d9（e8 42 8b ff ff）、0x41cb3c（e8 df 71 ff ff）、0x446f4c（e8 cf cd fc ff）、0x6c3753（e8 c8 05 d5 ff）。
- 调用 0x414080 的 1 处：0x41c213（e8 68 7e ff ff）。
- 视图连装块字节：c7 86/87 c0 06 00 00 50 22 7e 00，0x7e2250 为 1728 视图虚表，mdisp 1728 在 .text 中只有 8 条指令使用。
- 0x41b430 内保护：0x41b4d1 85 f6（test esi,esi）、0x41b4d3 74 30（je 0x41b505）。
- 结构布局：TypeDescriptor +0 == 0x7f9594、+8 为 ASCII .?AV...@@；COL 4 字节对齐、+0 == 0、+4 mdisp、+8 numContainedBases、+0xc pTypeDescriptor、+0x10 pCHD；vtable VA 判定为某 4 字节槽内 dword 本身是合法 COL VA 且下一个 dword 落在 .text，则槽地址 +4 即 vtable VA。

## 任务（逐项给数字与地址，先实测再填，禁止预估）
T1 调用者函数定界。对 5 个 rel32 站点逐个解出目标低 32 位地址并验证目标确实等于 0x413d20 或 0x414080，再回溯 prologue 求出每个调用者函数的入口地址（判据写清：向低地址扫 push ebp/sub esp,N/55 8b ec 之类的标准序，遇到 ret（c3）或 int3 填充（cc）即停止，并列出你接受的第一个入口候选与其前 8 字节）。给出 5 行表：站点地址 / 目标 / 调用者入口 / 入口前 8 字节 hex。

T2 调用点前的对象状态。对每个站点往前反汇编不超过 64 条指令，找出 this 指针的来源：是在 call 前 push 的表达式、还是 ecx 装载（thiscall），并回溯该寄存器的定义指令（mov / lea，给出地址与 hex）。输出 5 行：站点 / 传参方式（thiscall 或 stdcall 或 cdecl）/ this 寄存器 / 该寄存器最近一次定义指令地址与 hex / 该定义是从哪来的（全局地址、栈上局部、还是调用者参数）。

T3 esi 的身份。在 0x41b430 函数内（入口到第一个 ret，最多 300 条指令），对 esi 做一次完整 def-use 归纳：列出所有写 esi 的指令（地址 + hex + 助记符），特别是 0x41b4d1 之前最近一次写 esi 的指令。同时给出 0x41b430 的完整入口 prologue 字节，判断 esi 是 this（由调用者传）还是局部计算结果。输出：写 esi 指令全表（地址/hex）、0x41b4d1 前的最后一次定义、以及结论（esi 是 this 还是别的）。

T4 0x41b430 有没有外部调用者。全 .text 扫 e8 rel32 目标等于 0x41b430 的站点；再在 .rdata / .data 里扫是否存在 dword 值落在 [0x41b430, 0x41b430+函数长度) 的槽（函数指针表或虚表项）。给出：直接 call 站点数（逐个列地址）、dword 槽命中数（逐个列地址）、以及 0x41b430 是否出现在任何已解出的视图虚表槽里的判定（vtable VA 判定同上）。若两者都为 0，明确写：0x41b430 无静态可达调用者。

T5 与主视图装载的关系。列出 0x41b430 内 0x41b4d1 到 0x41b505 之间全部指令（地址 + hex + 助记符），指认被跳过的 5 条视图装载具体是哪 5 条（给地址与 imm），并回答：esi==0 时被跳过的是主视图（mdisp=0）装载还是别的。

T6 正反控。
- 正控：用同一套 rel32 解码器验证 0x41c213 的目标必须等于 0x414080（已知），0x41b1d9 的目标必须等于 0x413d20；再验证视图虚表判据对 0x7e2250 成立（槽内 dword 是合法 COL VA、下一 dword 在 .text 内），并给出 0x7e2250 前 8 个 dword。
- 反控：把目标地址改成 0x413d21 与 0x41b431（错一位），T1 与 T4 的命中必须降为 0；若不降说明解码器有容错泄漏。另做一条反控：把 esi 改名为 edi 重现 T3 的 def-use 归纳，命中集应不同（至少写 edi 的指令数不同）。

## 产物（写到 /home/t628/projects/ra2-campaign-forge/_r284/，目录不存在就自己建）
- cardX.py（全部脚本，可重跑）
- cardX.txt（全部输出，含 T1..T6 每项的标题行，数字必须能在 txt 里找到）
最后一行写 DELIVERED，并列出你实际用了多少轮。
