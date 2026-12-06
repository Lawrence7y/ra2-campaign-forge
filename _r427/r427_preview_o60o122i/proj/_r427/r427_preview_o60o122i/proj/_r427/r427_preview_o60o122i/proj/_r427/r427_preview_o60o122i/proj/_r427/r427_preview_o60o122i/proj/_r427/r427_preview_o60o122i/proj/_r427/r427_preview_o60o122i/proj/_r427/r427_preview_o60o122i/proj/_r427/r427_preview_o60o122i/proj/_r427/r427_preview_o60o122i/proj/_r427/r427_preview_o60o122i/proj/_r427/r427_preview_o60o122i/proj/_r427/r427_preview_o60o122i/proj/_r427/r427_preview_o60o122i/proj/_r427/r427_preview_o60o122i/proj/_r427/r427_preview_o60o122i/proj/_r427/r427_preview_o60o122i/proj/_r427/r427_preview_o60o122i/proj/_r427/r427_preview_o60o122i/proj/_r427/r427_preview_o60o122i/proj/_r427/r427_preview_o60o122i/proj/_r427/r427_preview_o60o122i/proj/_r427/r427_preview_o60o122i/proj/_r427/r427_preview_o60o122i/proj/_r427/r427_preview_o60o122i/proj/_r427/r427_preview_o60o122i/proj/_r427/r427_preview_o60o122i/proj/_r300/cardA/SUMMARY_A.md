# R300 Card A 静态证据摘要（主会话校正版）

任务：0x87bf50..0x87c1d0 范围内，0x7cb390..0x7cb3ab 的运行时初始化循环与以 0x87bf60 为基址的第二循环，填充同一个对象数组还是两个不同结构。

判词：H1，一个共享的 stride-0x20 对象数组。两个循环是同一初始化 pass 的两个阶段，入口为 0x7cb3ab 到 0x7cb3ad 的直接 fallthrough，中间无 call。

判别性观察：
- Loop A 枚举 0x87bf50 + k×0x20（k=0..19）共 20 个对象地址，把每个地址作为指针写入外部运行时表 [0xb78bc4 + ecx]；上界 0x87c1d0 为 exclusive。
- Loop B 从 0x87bf60 开始，步长同为 0x20，上界 0x87bfc0 exclusive，共 3 槽：0x87bf60、0x87bf80、0x87bfa0，恰是对象 0、1、2 的 +0x10 字段。磁盘静态值 +0x10 分别为 0、1、2，与对象序号一致；若它们是另一数组的基槽，该模式不成立。
- Dispatcher 0x7cb3fd / 0x7cb44f 以 0x87bf50 为基、cmp 0x87c1b0 且 ja 拒绝，故 0x87c1b0 被接受，索引 (va-0x87bf50)>>5 + 0x1c 覆盖 0x1c..0x2f 共 20 项；0x87c1d0 的 0x19930520 是尾随 sentinel，不是第 21 个数组槽。

字节锚点（PE ImageBase 0x400000，.data RVA 0x412000 / raw 0x412000）：
- 0x87bf50 前 16 字节 e08bb70000000000e08bb70001010000
- 0x87bf60 前 16 字节 00000000000000000010000000000000
- 0x87bf70 +0x0c dword = 0x2，+0x10 dword = 0x1
- 0x87bf90 +0x0c dword = 0x2，+0x10 dword = 0x2
- 0x87c1b0 全零；0x87c1d0 = 0x19930520

TSV 交叉引用（_r281_lead/insn.tsv，1392706 行，sha256 3677ef4c…）：
- 0x87bf50：7cb392、7cb3fd、7cb44f 三处
- 0x87bf60：7cb3af 一处
- 0x87c1b0：7cb406、7cb458 两处
- 0x87c1d0：7cb3a6、7cc1ab、7cc1b4 三处

控制：正控为同函数 stride-0x20 循环与 dispatcher 的 sar 5；反控 0x87bf30 为 ASCII object@@ 加指针、0x87c1f0 为下降指针串，均不在两个循环范围。未启动 gamemd.exe，未推断运行期值，未对整段 .text 开 detail 反汇编。

任务号：1823（R300-CARD-A-LOOPS），harness 报告 5 轮 / 6.68 分钟；result.txt 内部自报 34 轮含跨家族审计对账，两者口径不同，以 harness 为准。
