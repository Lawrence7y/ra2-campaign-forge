# R283-A · 执行卡（hy4flash-free/exec），IFlyControl 视图三处装载的前置条件与所属函数

角色：exec（执行取证）。只写你自己的产物文件，禁止修改 R14_COMMON / LEAD_LOCK / GOAL_THREE_TARGETS / STATUS_BOARD / BOARD_ARCHIVE / FACT_INDEX，禁止派发子代理，禁止运行 gamemd.exe。80 轮配额，一次取证纪律：每条命令尽量一次输出全部证据，禁止一条命令只查一个地址。

## 环境
- 镜像（只读）：/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- 共享读取器：/home/t628/projects/ra2-campaign-forge/_r279/common.py
  提供 B（bytes）、SECS、TIVFT=0x7f9594、sec_of(va)->(段名, 文件偏移)、dw(va)、raw_span(段名)。
  sec_of 返回 (None,None) 表示该 VA 无文件后备，必须当 None 处理。
- 段表：.text VA 0x401000 vsize 0x3df38d raw 0x1000；.rdata VA 0x7e1000；.data VA 0x812000
- 库：python3 + capstone。capstone.x86 的 X86_OP_IMM 是 2、X86_OP_MEM 是 3，必须显式 from capstone.x86 import X86_OP_IMM, X86_OP_MEM（import * 不含）。
- 防 OOM 硬红线：严禁对整段 .text 开 detail=True 一次性 md.disasm()。只用 md.disasm_lite() 或 <=64KB 分块流式迭代并及时释放，仅对命中函数单独开 detail=True。
- 后台命令必须带 timeout。

## 已实测的起点事实（主会话已验字节，可直接引用）
三处装载点字节完全同形：
- 0x413da2  c7 86 c0 06 00 00 50 22 7e 00   = mov dword[esi+0x6c0], 0x7e2250
- 0x4140a4  c7 87 c0 06 00 00 50 22 7e 00   = mov dword[edi+0x6c0], 0x7e2250
- 0x41b4fb  c7 86 c0 06 00 00 50 22 7e 00   = mov dword[esi+0x6c0], 0x7e2250
0x7e2250 是 AircraftClass 的 IFlyControl 接口视图虚表（mdisp=1728=0x6c0，9 槽）。

## 任务（逐项给数字，数字必须先实测再填，禁止预估）
T1 函数定界。对上面三个装载点，各自回溯到所属函数起点（判据写清楚：向上扫 prologue 形态，如 55 8b ec / 83 ec xx / 6a xx 68 xx 等；遇到明显函数尾 ret/ret n 之后的下一条即为新函数起点；如实写你用的判据）。给出每个函数的起址、估计长度（到下一个函数起点或首个对齐空隙）、以及函数内全部指令条数（用 capstone detail 只对这三段单独开）。

T2 装载前置条件。对每个函数，输出该装载点之前 0x6c0 装载是否受条件跳转保护：列出从函数入口到装载点之间的全部 cmp / test 指令（地址、字节、操作数），并标出装载点位于哪个基本块、该基本块被哪些 jcc 支配。关键产物：三个函数各自在装载前比较的对象字段位移 K（如 cmp dword[esi+K]），去重后给出 K 的集合；若无任何 cmp 则明写无。

T3 装载次数与同函数内其它视图。每个函数内除 0x6c0 外是否还装载了别的视图虚表（即 mov dword[obj+disp], <其他虚表VA>）？列出全部 (地址, disp, imm) 三元组。判定判据：imm 落在 .rdata/.data 且 imm-4 处的 dword 指向一个合法 COL（COL 判据：4 字节对齐、+0==0、+0xc 指向 TypeDescriptor，而 TypeDescriptor 的 +0 == 0x7f9594，+8 是 ASCII 名 .?AV...@@）。

T4 调用关系。三处装载点是否位于同一函数的不同分支，或三个独立函数？给出证据：函数起址相同/不同、以及三函数是否互相 call（在 .text 里搜 e8/e9 指向三者起址的站点，给出站点地址列表）。

T5 正反控（必须做，结果写进产物）。
  正控：用同一套回溯脚本对已知函数起点做自检——取 0x41b6a0（已知函数，177 字节，59 条指令）应能正确报出起点与条数。
  反控：把装载点地址人为 -1 或 +1 后重跑 T2，条件跳转支配关系必须发生变化或装载点不再被识别（若结果完全相同说明支配判据形同虚设，必须如实报告并修正）。

## 产物（全部写到 /home/t628/projects/ra2-campaign-forge/_r283/）
- cardA.txt：上述 T1..T5 的全部数字与结论，分节写，每节标题以 T1/T2/... 起头。
- cardA.py：产生 cardA.txt 的脚本本体，可直接重跑。
- 若某量确实无法静态确定，写 UNKNOWN 并说明缺哪条证据，禁止编数。

## 输出纪律
- 全部路径用绝对路径。
- 结论只写实测数字与字节，不写推测性语义（例如不要写"这大概是飞行控制初始化"这类无字节支撑的话）。
- 最后给一段 6 行以内的 SUMMARY，列出可供主会话独立复算的关键数字。
