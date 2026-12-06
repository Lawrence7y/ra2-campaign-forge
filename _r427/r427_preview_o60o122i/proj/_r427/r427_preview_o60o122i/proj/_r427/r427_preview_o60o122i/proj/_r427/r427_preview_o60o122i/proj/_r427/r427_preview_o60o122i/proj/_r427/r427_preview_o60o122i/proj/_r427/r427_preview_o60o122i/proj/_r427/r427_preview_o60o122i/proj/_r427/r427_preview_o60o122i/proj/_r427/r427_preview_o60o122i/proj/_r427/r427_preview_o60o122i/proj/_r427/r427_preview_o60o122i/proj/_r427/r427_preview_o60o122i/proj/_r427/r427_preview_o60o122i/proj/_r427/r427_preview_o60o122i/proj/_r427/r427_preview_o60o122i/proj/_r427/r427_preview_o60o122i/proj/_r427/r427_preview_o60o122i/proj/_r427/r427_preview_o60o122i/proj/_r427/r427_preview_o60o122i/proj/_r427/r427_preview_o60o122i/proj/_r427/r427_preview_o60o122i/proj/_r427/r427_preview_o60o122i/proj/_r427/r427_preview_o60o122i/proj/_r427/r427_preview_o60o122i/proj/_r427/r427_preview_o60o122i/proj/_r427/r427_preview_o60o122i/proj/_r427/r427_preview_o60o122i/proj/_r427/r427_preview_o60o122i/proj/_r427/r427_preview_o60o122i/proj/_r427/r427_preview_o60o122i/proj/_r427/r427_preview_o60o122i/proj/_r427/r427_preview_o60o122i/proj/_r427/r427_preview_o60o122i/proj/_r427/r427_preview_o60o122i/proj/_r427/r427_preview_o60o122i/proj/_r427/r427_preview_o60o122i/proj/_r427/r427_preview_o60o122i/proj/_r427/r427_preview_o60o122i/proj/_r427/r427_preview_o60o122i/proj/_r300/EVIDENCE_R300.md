# R300 静态本体证据 — 0x87bf50 初始化循环对比与 0x7c9442 上游参数定性

## 0 问题与判据

问题 A：0x7cb390..0x7cb3ab 的运行时初始化循环与以 0x87bf60 为基址的第二循环，填充一个共享对象数组还是两个不同结构。H1 表示一个 stride-0x20 对象数组的两个阶段；H2 表示两个不同结构。判据：直接 fallthrough、步长与边界、+0x10 字段对齐、dispatcher 索引、PE 字节锚点、TSV 交叉引用。不推断运行期值或可达性。

问题 B：追踪 0x7c8e17 和 0x7c9430 两个转发体的上游调用者，测试未改写入口 [esp+4] 是槽位索引还是对象指针。H1 表示槽位索引；H2 表示对象指针；H3 表示不确定。判据：E8 rel32 调用者计数、严格体栈账务、阈值比较、来源形式与正反控。不推断运行期值。

语料：PE ra2bench/gamemd.exe，sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476；TSV _r281_lead/insn.tsv，sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行。未启动 gamemd.exe；全段线性扫描用 disasm_lite 或原始字节 E8 扫描，detail 仅用于命中地址；无孤儿进程。

## 1 任务与轮次

| 卡 | 任务号 | 模型 | harness 轮数 | 交付物 | 判词 |
|---|---|---|---|---|---|
| A | 1823 | work/cn:hy4flash-free | 5 | _r300/cardA/result.txt、SUMMARY_A.md（主会话校正） | H1 |
| B | 1824 | work/cn:hy4flash-free | 26 | _r300/cardB/result.txt、SUMMARY_B.md（主会话校正） | H3 |

两张卡均请求 80 轮、预算 8 分钟，未 OVERTIME。卡 A result.txt 自报 34 轮含跨家族对账，卡 B 自报 18 轮，与 harness 计数口径不同，本记录以 harness 为准。两份执行器原 SUMMARY 文件为旧任务残留，已备份为 _r300/STALE_cardA_SUMMARY_A.md 与 STALE_cardB_SUMMARY_B.md，并由主会话据 result.txt 与复算结果校正。

主会话独立复算：_r300/lead/lead_recompute.py / lead_recompute.txt，33/33 PASS。复算内容含输入哈希与行数、PE 段表与 ImageBase、8 个 PE 字节锚点、Loop A 完整指令序列、Loop B 关键指令与步幅、TSV 交叉引用计数、E8 rel32 调用者计数、两转发体与 0x7c9442 关键指令、阈值全局字节、正反控。所有执行器结论经复算后才采信。

## 2 问题 A：同一对象数组的两个阶段，H1

Loop A 0x7cb390..0x7cb3ab：
- 0x7cb390 xor ecx,ecx；0x7cb392 mov eax,0x87bf50；0x7cb397 mov edx,[0xb78bc4]；0x7cb39d mov [ecx+edx],eax；0x7cb3a0 add eax,0x20；0x7cb3a3 add ecx,4；0x7cb3a6 cmp eax,0x87c1d0；0x7cb3ab jl 0x7cb397。
- 上界 0x87c1d0 exclusive，槽数 (0x87c1d0-0x87bf50)/0x20 = 20。Loop A 将 20 个对象地址作为指针发布到外部表 [0xb78bc4 + ecx]，不写对象内部字段。

Loop B 0x7cb3ad..0x7cb3e1：
- 由 0x7cb3ab 直接 fallthrough 进入，无中间 call。
- 0x7cb3af mov edx,0x87bf60；0x7cb3b8 sar esi,5；0x7cb3be mov esi,[esi*4+0xb78a80]；0x7cb3d4 or dword [edx],0xffffffff；0x7cb3d7 add edx,0x20；0x7cb3db cmp edx,0x87bfc0；0x7cb3e1 jl 0x7cb3b4。
- 步长同为 0x20，上界 0x87bfc0 exclusive，3 槽 0x87bf60/0x87bf80/0x87bfa0，恰是对象 0/1/2 的 +0x10 字段。ecx 仅为 0、1、2，故 esi=ecx>>5 恒为 0，源行恒为 [0xb78a80]，行偏移 0x00/0x24/0x48。

Dispatcher 交叉验证：0x7cb3fd、0x7cb44f 以 0x87bf50 为基，cmp eax,0x87c1b0 / ja 拒绝，故 0x87c1b0 被接受；索引 (va-0x87bf50)>>5 + 0x1c 覆盖 0x1c..0x2f 共 20 项。0x87c1d0 处 0x19930520 为尾随 sentinel，另有 0x7cc1ab/0x7cc1b4 独立静态引用，不是第 21 个数组槽。

PE 字节锚点：0x87bf50 前 16 字节 e08bb70000000000e08bb70001010000；0x87bf60 前 16 字节 00000000000000000010000000000000；0x87bf70 +0x0c dword 0x2、+0x10 dword 0x1；0x87bf90 +0x0c dword 0x2、+0x10 dword 0x2；0x87c1b0 全零；0x87c1d0 0x19930520。+0x10 的 0/1/2 与对象序号一致，支持同一数组内的字段而非另一数组基槽。

TSV 直接引用：0x87bf50 三处（7cb392、7cb3fd、7cb44f）；0x87bf60 一处（7cb3af）；0x87c1b0 两处（7cb406、7cb458）；0x87c1d0 三处（7cb3a6、7cc1ab、7cc1b4）。正反控：0x87bf30 为 ASCII object@@ 加指针，0x87c1f0 为下降指针串，均不在循环范围，零相关引用。

结论：同一初始化 pass 的 phase 1 发布对象指针、phase 2 标记前三个对象的 +0x10 字段。无运行期值推断。

## 3 问题 B：入口参数是字节数标量，H3 限定结论

E8 rel32 字节扫描与 TSV 交叉引用一致：0x7c8e17 有 2832 个直接调用者，0x7c9430 有 54 个，0x7c9442 恰好两个（0x7c8e1d、0x7c943a）。伪地址 0x7c8e18、0x7c9431 零命中。

转发体栈账务：
- 0x7c8e17 体：push 1 后深度 4；0x7c8e19 push [esp+8] 在深度 4 处取值，等于体入口 [esp+4]；0x7c8e1d call 时深度 8。体内无对该入口槽写入。
- 0x7c9430 体：push [0xb782c4] 后深度 4；0x7c9436 push [esp+8] 在深度 4 处取值，等于体入口 [esp+4]；0x7c943a call 时深度 8。体内无对该入口槽写入。

下游消费：0x7c9442 严格体 cmp [esp+4],-0x20 / ja，push [esp+4] 调用 0x7c946e；0x7c9473 cmp esi,[0x87c584]，该全局静态字节 f8030000 = 0x3f8。该值按大小分发分配路径，未见表索引或对象字段解引用。

上游来源：立即数字节数 0x124、0x12、0x80、0x480、4；以及 0x5d85ae、0x5d874a 的 lea eax,[ebp*4] 元素数转字节数。正控 0x5d8784 mov edx,[edx+eax*4-4] 才是真实索引；反控立即数与伪地址。故 H1 槽位索引未成立、H2 对象指针被否证；选 H3 并限定为字节数/尺寸标量。不声称运行期数值或返回指针的对象身份。

## 4 边界与写入

未改门禁、FACT_INDEX、四件套；未启动 gamemd.exe；无整段 detail 反汇编；无孤儿进程。四件套追加见本轮收口记录。
