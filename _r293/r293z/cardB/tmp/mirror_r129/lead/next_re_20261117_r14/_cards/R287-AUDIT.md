# R287-AUDIT · 跨家族只读复核：TabClass 主视图虚表基址订正（0x7edfb4 而非 0x7edfe0）与命令槽元素类身份（ShapeButtonClass）

工作库：/home/t628/projects/ra2-campaign-forge
二进制：ra2bench/gamemd.exe（32 位 PE，.text VA 0x401000）
输出目录：/home/t628/projects/ra2-campaign-forge/_r287/
角色：只读审计（recheck）。禁止修改任何四件套文件（R14_COMMON/LEAD_LOCK/GOAL_THREE_TARGETS/STATUS_BOARD/BOARD_ARCHIVE），
只允许写 _r287/audit/ 下的自测脚本与证据文件。

## 背景：主会话本轮提出两项主张，需要你独立检验（不要照抄，要自己算）

主张 1（订正既有事实）：R286 曾记录「0x6d0680 作为 dword 全镜像唯一出现于 .rdata 0x7edfdc = 虚表 0x7edfe0 槽 0」。
主会话本轮认为该虚表基址是 0x7edfb4，不是 0x7edfe0，0x7edfdc 是 0x7edfb4 的槽 10（off 0x28）。
主会话给出的理由：两个 TabClass 构造器 0x5be9c7 与 0x6cfe86 都把 0x7edfb4 写入 [esi]；
0x7edfb4 前一个 dword 是 COL 0x805ea0（pTD = .?AVTabClass@@，COL offset = 0）；
0x7edfb4 起连续 55 个 dword 全部落在 .text；0x7edfe0 作为 dword 在全镜像出现 0 次。

主张 2（新事实）：命令槽数组 0xb0c1c0 的元素虚表 0x7e8088 前导 COL 0x7fffb8，pTD = .?AVShapeButtonClass@@，
numBase = 5（ShapeButtonClass/ToggleClass/ControlClass/GadgetClass/LinkClass，mdisp 全 0），
故 25 个「命令槽」元素其实是 UI 按钮（Gadget 派生）对象，不是抽象命令状态结构。

## 任务（每条一次取证，一条命令输出全部证据；只读；上限 50 轮）
T1 独立复核主张 1：给出 0x5be9b0 与 0x6cfe20 两个函数体内全部写入 [esi] 或 [esi+K] 的指令
   （地址、原文、字节），并指出哪个立即数是主视图虚表、哪个是 +0x5518 次视图虚表。
   另给出 0x7edfb4 起连续 dword 中第一个非 .text 值的地址与值，以及该地址的后一个 dword。
T2 独立复核「0x7edfe0 出现 0 次」：用纯字节扫描（struct.pack 全镜像 find）统计 0x7edfe0、0x7edfdc、0x7edfb4、
   0x7edfac 四个 dword 在全镜像的出现次数与文件偏移，并折算成 VA 与所属段。
T3 独立复核 RTTI：解析 0x7edfb4 与 0x7edfac 各自前一个 dword 指向的 COL 结构，
   给出 sig/offset/cdOffset/pTD/pCHD、pTD+8 的类名、pCHD 的 numBase 与各 BaseClassDescriptor 的
   TD 名 / mdisp / pdisp / vdisp / attributes。判定两个 COL 是否指向同一个 TypeDescriptor 与同一 ClassHierarchyDescriptor。
T4 独立复核主张 2：解析 0x7e8088 前一个 dword 指向的 COL，给出类名、numBase、五个基类名与 mdisp；
   统计 0x7e8088 起连续 .text 指针的个数 N，并给出第 N+1 个 dword 的地址与值。
T5 反向检验（重要）：主张 2 说「槽元素是 UI 按钮」。请找反证或支持的独立线索：
   (a) 槽数组基址 0xb0c1c0 与元素跨度 0x60 是否有构造器背书（给出站点指令）；
   (b) 该构造器装入的虚表立即数是否就是 0x7e8088（给出指令字节）；
   (c) 全镜像中 0x7e8088 的 dword 出现站点（文件偏移 + VA + 段），逐个说明是否是装表指令。
   若 (b) 不成立，明确写出 NOT_CONFIRMED 并给出正确的虚表立即数。
T6 结论：对主张 1、主张 2 各给 CONFIRMED / REFUTED / NOT_DETERMINED，并给出决定性证据行号或地址。
   若与主会话相反，必须写出你的复算命令与原始输出片段。

## 硬性纪律
- 只读：不得写入四件套文件，不得修改 check_disc.py 或任何 FACT_INDEX。只写 _r287/audit/。
- 禁止对整段 .text 开 detail=True 一次性 disasm；只对函数局部缓冲区开 detail。命令带 timeout。
- 一条 Bash 一次输出全部证据，禁止逐条单点命令磨预算。上限 50 轮。
- 交付 _r287/audit/auditA.py 与 _r287/audit/auditA.txt（逐项 PASS/FAIL + 原始证据）。
- 反控：把 0x7edfb8 当作虚表基址再算一次槽号，必须得到与 0x7edfb4 不同的结果（用于证明基址偏移敏感）。
