R293AC-AUDIT 只读跨家族审计卡。工作目录 /home/t628/projects/ra2-campaign-forge。只复核，不修改任何文件，不启动 gamemd.exe，不做动态采样，禁止逐条命令磨预算。请申请 50 轮，用一条 Python 命令一次输出全部复核证据。所有文本禁止反引号。

审计对象：hy4 执行卡 A/B 的以下结论，产物在 _r293/r293ac/cardA/summary.json、_r293/r293ac/cardB/summary.json、_r293/r293ac/report 对应目录。
C1 0x42ac00 的直接调用者仅 0x5671a5 与 0x6851a7，入口 0x567110/0x685120。
C2 两调用者在 call 前的 ecx 最后定义均为 mov ecx,0x87e8b8，即 this 为 .data 常量地址 0x87e8b8；第一个栈参数调用者1是 0x56719f push ecx（ecx 来自 0x567196 lea ecx,[esi+0xec]），调用者2是 0x685197 push 0x87f8d4。
C3 0x42ac00 序言 push esi/mov esi,ecx/push edi 后 [esp+0xc] 对应调用者 call 前 esp+4 的最后一次 push；调用者1 call 前 esp 相对入口 -20，调用者2 -8。
C4 0x42ac56 mov ecx,[eax+0xc] 与 0x42ac59 mov edx,[eax+8] 均为读，函数内无对 +8/+0xc 写；调用者区间内无对 [esi+0xec]/[esi+8]/[esi+0xc] 写。
C5 0x580000..0x590000 的 dim 引用：TSV 操作数口径 66，卡 B 的 Capstone disasm_lite 分块地面真 64，差集 TSV-only 为 0x58be20 与 0x58bead；两地址在直接单点 capstone detail=True 解码下均为 mov eax,dword ptr [0x89c2dc]（字节 a1dcc28900），所以 64 是分块边界伪影，66 为静态可信口径。
C6 正反控：0x42ac52=8b44240c mov eax,[esp+0xc]；两 E8 rel32 回算命中 0x42ac00；0x42ac75=57 push edi 非 call；0x5a0fff TSV 是伪指令 0f 而真实为 imul eax,[0x89c2dc]；0x89c2dd 操作数零命中。

任务：用一条 Python 命令复核 C1 至 C6。要求：
1 从 TSV 全量扫描直接 call 0x42ac00，输出所有地址与字节。
2 用 python3-pefile 复核 exe sha 与节表，capstone detail=True 仅对 0x42ac00 小区间、0x567110..0x5671a5、0x685120..0x6851a7、0x58be20/0x58bead、0x5a0fff 单点精解，禁止整段 detail disasm。
3 独立重放两个调用者从入口到 call 的 push/pop/add esp/sub esp，输出 esp 偏移与最后一次 push，检查 ecx 最近定义。
4 单独检查 0x58be20 与 0x58bead 字节，并解释分块解码为何可能漏掉它们。
5 对每条 C1..C6 给 CONFIRMED 或 REFUTED，并给出可复算数字；不确定写 PARTIAL，不得脑补。
6 输出写入 _r293/r293ac/audit/report.txt（纯文本无反引号）和 _r293/r293ac/audit/report.json（无反引号），字段包含 verdicts、evidence、self_test_pass、self_test_fail。