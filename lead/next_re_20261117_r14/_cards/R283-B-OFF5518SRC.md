# R283-B · 执行卡（hy4flash-free/exec），位移 0x5518 的上游来源：GScreen 子对象起点假说的正反检验

角色：exec（执行取证）。只写你自己的产物文件，禁止修改 R14_COMMON / LEAD_LOCK / GOAL_THREE_TARGETS / STATUS_BOARD / BOARD_ARCHIVE / FACT_INDEX，禁止派发子代理，禁止运行 gamemd.exe。80 轮配额。一次取证纪律：每条命令尽量一次输出全部证据。

## 环境
- 镜像（只读）：/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- 共享读取器：/home/t628/projects/ra2-campaign-forge/_r279/common.py
  提供 B（bytes）、SECS、TIVFT=0x7f9594、sec_of(va)->(段名, 文件偏移)、dw(va)、raw_span(段名)。
- 库：python3 + capstone（X86_OP_IMM 是 2、X86_OP_MEM 是 3，显式 from capstone.x86 import）。
- 防 OOM 硬红线：严禁整段 .text 一次性 md.disasm(detail=True)。用 disasm_lite 或 <=64KB 分块。
- 后台命令必须带 timeout。

## 结构布局（主会话实测，直接用，不要另立一套）
- TypeDescriptor：+0 == 0x7f9594，+8 是 ASCII 名 .?AV...@@
- COL：4 字节对齐、+0 == 0、+4 mdisp、+8 numContainedBases（接口虚函数数）、+0xc pTypeDescriptor、+0x10 pCHD
- CHD：+8 numBaseClasses（数组长度）、+0xc pBCDArray（DWORD 指针数组）
- BCD：0x14 字节，+0 pTD、+4 numContainedBases、+8 mdisp、+0xc pdisp、+0x10 vdisp
- vtable VA 判定：某 4 字节槽内 dword 值本身是合法 COL VA 且紧邻下一 dword 落在 .text，则该槽地址 +4 即 vtable VA

## 已实测起点事实（可直接引用）
- INoticeSink 接口视图在 MouseClass / TabClass / ScrollClass 上出现于 mdisp = 21784 = 0x5518，三张视图虚表分别 0x7e195c / 0x7edfac / 0x7f108c。
- 0x5518 在 .text 中恰好 8 条指令使用：0x40d29b / 0x5bda68 / 0x5be0b4 / 0x5be9bd / 0x5be9cd / 0x6922cb（存储）+ 0x6cfe30 / 0x6d0239（lea）。
- 主会话此前观察过：BCD 里存在 mdisp == 0x5510 的条目。

## 任务（逐项给数字，先实测再填）
T1 三张 BCD 全表。对 MouseClass / TabClass / ScrollClass 三个含 mdisp==0x5518 视图的类，各打印其 CHD 的 BCD 全表：每条给 序号、类名、numContainedBases、mdisp、pdisp、vdisp。特别标出 mdisp 落在 [0x54f0, 0x5530] 区间的条目。

T2 假说 H1 的正面检验。"0x5518 == 某个基类子对象起点 + 8"。做法：在三个类的 BCD 全表里找出所有 mdisp == 0x5510 的条目，检查其类名是否为 GScreen 家族（GScreen / IGameMap / Display / Map / Radar / Power / Sidebar / Tab / Scroll 等），并检查 0x5518 == 0x5510 + 8 是否成立。给出命中数与反例数。

T3 假说 H1 的反面检验。"0x5518 是某基类对象大小对齐后的自然起点"。做法：枚举全镜像 CHD 中所有 BCD 条目的 mdisp 值，统计有多少 BCD 条目的 mdisp 恰好等于 0x5518、0x5510、0x5520、0x5530；以及 mdisp 大于 0x1000 的全部取值及其出现次数（用于判断 0x5518 是不是孤立值）。给出直方图（大于 0x1000 的部分，完整列出）。

T4 从构造器侧反推。0x6cfe30（lea edi,[esi+0x5518]）与 0x6d0239（lea eax,[esi+0x5518]）各自所在函数的入口起址（回溯 prologue，判据写清）。在这两个函数内，找出对 [esi+K] 的存储指令（mov/c7 形）中最小的若干 K 与最大的若干 K，判断该函数是否就是 0x5518 子对象所在类的构造器（若是，被构造对象的基址就是 esi，0x5518 即该子对象在父对象内的偏移）。给出 K 的排序列表（去重，前 20 个与后 20 个）。

T5 交叉验证。取 ScrollClass 的 mdisp==0 主视图虚表（已知）与 0x6cfe30 / 0x6d0239 的装载关系：这两个函数里是否装载了 0x5518 位置上的 INoticeSink 视图（即是否有 mov dword[reg+0x5518], <0x7e1fbc 或 0x7f...>）？给出站点地址与 imm。

T6 正反控。
  正控：同一套 mdisp 直方图脚本对已知量做自检——全镜像 COL 总数应为 1216、可解虚表 1214、CHD 954；若你的脚本报出别的数，说明口径不一致，必须说明差异来源。
  反控：把目标位移从 0x5518 改成 0x5f5f5f，T1..T5 的命中必须全部为 0；若不为 0 说明脚本有硬编码泄漏。

## 产物（写到 /home/t628/projects/ra2-campaign-forge/_r283/）
- cardB.txt：T1..T6 全部数字与结论，分节，每节以 T1/T2/... 起头。
- cardB.py：脚本本体，可重跑。
- 无法静态确定的写 UNKNOWN 并说明缺哪条证据，禁止编数。

## 输出纪律
- 绝对路径。只写实测字节与数字，不写无字节支撑的语义推测。
- 最后 6 行以内 SUMMARY，列出可独立复算的关键数字。
