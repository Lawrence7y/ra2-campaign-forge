# R291K 跨家族审计卡（deepseek 只读）

轮次：R291K
工作目录：/home/t628/projects/ra2-campaign-forge
角色：audit（provider magpie-anthropic，model work/cn:deepseek-v4.1-flash，申请 50 轮，只读）
任务号：1150
待审对象：_r291/r291k/cardA.py 与 cardA.txt、cardB.py 与 cardB.txt（由两张 hy4flash-free 执行卡产出）。

全局纪律：
1. 一次取证纪律：用一条命令运行一个 python3 脚本完成全部复核，禁止逐条单点命令。
2. 禁止修改任何文件（只读审计）；输出文件 _r291/r291k/audit.txt 除外。禁止反引号字符出现在卡片与输出文件。
3. 只复核、不复算卡内已经自证的全部 52 行；聚焦结论判据与反控是否成立。
4. 禁止对整段 .text 开 capstone detail=True；复用 insn.tsv 文本与 PE 原始字节。
5. 输出每条为 ITEM n / CLAIM / VERDICT PASS 或 FAIL 或 UNDETERMINED / REASON（含实测数字）；末行 SUMMARY 与 PASS/FAIL/UNDETERMINED 计数。

待核项（逐项给实测数字，不得照抄执行卡）：
A1. 直接读 PE 0x7ee5f4 的 52 个 dword 并与 symbols.json Megawealth vfuncs 逐项比对：相等数、首不等项。
A2. 按终止符口径（第一条 ret/retn/jmp/ud2/int3）计算 52 槽函数体指令数：slot0/1/2/3/35 分别是多少；slot1 与 slot2 是否确为 2 条；slot0 是否 12 条。
A3. 52 槽中 body 内含 call 0x5d5d20 的槽号列表；是否只有 slot0。
A4. 按地址排序后任意相邻槽函数体区间是否重叠（含首尾地址），给出 overlap 数；另报告执行卡所说 naive_consecutive_order_overlap 概念是否成立（vtable 槽序非地址单调，exemplar slot0 到 slot1 地址回退）。
A5. 反控错位虚表 0x7ee5f5 读 52 dword 是否与 JSON 不等（给出不等数）；若不等数不是 52 解释原因。
A6. 反控 slot1 用 0x30 定长窗口得多少条、与终止符口径差多少；是否确实跨入 0x5c0e40。
B1. 0x5c9420 四路引用（操作数文本、E8/E9 rel32 解码、全 PE dword、988 类 vfuncs）计数是否全 0，分别给数。
B2. 0x5c9440 四路引用计数与 Megawealth slot0 归属；0x5d5d20 是否 13 条（6 jmp + 7 call），逐条列出地址助记符。
B3. 0x5c9420 jmp 目标 rel32 解码是否等于 0x5d5d20；0x5c9440 内 call 0x5d5d20 的 rel32 解码是否正确；0x5c9440 body 是否恰 12 条且不含 0x5c9470 起函数。
B4. 执行卡 B 的结论 H1（静态不可达）是否在其边界声明内成立；检查有没有把静态不可达写成运行时不可达，或把静态推断升格为运行时事实。
C1. 两张卡的 .py/.txt 是否含反引号；insn.tsv 总行数与升序；EXE sha256 是否与基准一致。
C2. cardA 报告「50/52 个 VA 被其他类共享」是否复算成立（按 988 类 vfuncs 聚合，给出共享 VA 数）；注意这是静态计数，不得推断运行时。

交付：_r291/r291k/audit.txt。最后一行输出 SUMMARY 与 PASS/FAIL/UNDETERMINED 计数。任何 FAIL 必须给可执行的具体订正数字，不得空泛质疑。
