R293AD-AUDIT 只读跨家族审计卡。工作目录 /home/t628/projects/ra2-campaign-forge。只复核，不修改任何文件，不启动 gamemd.exe，不做动态采样，禁止逐条命令磨预算。请申请 50 轮，用一条 Python 命令一次输出全部复核证据。所有文本禁止反引号。

审计对象：hy4 执行卡 A/B 对 gamemd.exe 静态镜像的以下待验结论，产物在 _r293/r293ad/cardA/ 与 _r293/r293ad/cardB/ 目录（report.txt 与 summary.json），权威语料 ra2bench/gamemd.exe 与 _r281_lead/insn.tsv。

C1 全 TSV 扫描中操作数或字节含 87e8b8 的指令 28 条、含 87f8d4 的指令 2 条，后者为 0x685197 push 0x87f8d4 与 0x68554f mov dword ptr [0x87f8d4],eax。
C2 0x87e8b8 与 0x87f8d4 都落在 .data 节虚拟范围，虚拟地址大于 raw 数据覆盖末尾，属于零填充区；静态只能确认地址值，不可附着类型或字段名。
C3 0x68554f 所在函数的 eax 最近定义可由同函数指令静态重放得到；0x68554f 与 0x685120 是否同函数须由最近 ret 边界判定，不能凭地址接近推断。
C4 0x567110 的直接调用者恰为 0x567092 与 0x5670e2；0x685120 的直接调用者恰为 0x67e685；三处 E8 rel32 回算分别命中各自目标。
C5 0x567110 的两个上层函数在调用点前若 ecx 最近定义为函数入口形参，则上层对象源链静态未决，不得写成具体对象；若定值到可复算常量或 lea 表达式则须列出地址与指令原文。
C6 0x567100..0x5671b0 内无对含 0xec 偏移的写；0x567196 字节 8d8dec000000 单点精解为 lea ecx,[esi+0xec]；0x685197 字节 68d4f88700；0x68554f 字节 a3d4f88700；0x5671a0 与 0x68519c 字节 b9b8e88700。

任务：用一条 Python 命令复核 C1 至 C6。要求：
1 独立扫描 TSV 全量并输出两个常量的全部引用地址、字节、分类计数；不采信卡 A/B 自己的计数。
2 用 python3-pefile 复核 exe sha、节表、两个常量地址的节归属和 raw/virtual 覆盖判定；capstone detail=True 仅用于 0x567196、0x685197、0x68554f、0x5671a0、0x68519c 单点或不超过 64 字节窗口，禁止整段 detail disasm。
3 独立做 E8 rel32 全量扫描，验证 0x567110 与 0x685120 的直接调用者集合；通过最近 ret 找 0x68554f 所属函数边界并与 0x685120 入口比较。
4 独立重放两个上层函数的 ecx 最近定义，给出可复算结论；不可判定时明确 PARTIAL 或 REFUTED，不得脑补对象身份。
5 对每条 C1..C6 给 CONFIRMED、REFUTED 或 PARTIAL，并附可复算数字与地址；对卡 A/B 的数字不一致处逐条列出差异。
6 输出写入 _r293/r293ad/audit/report.txt（纯文本无反引号）和 _r293/r293ad/audit/report.json（UTF-8 无反引号），字段包含 verdicts、evidence、discrepancies、self_test_pass、self_test_fail。
