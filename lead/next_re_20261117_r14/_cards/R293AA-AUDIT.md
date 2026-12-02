工作目录 /home/t628/projects/ra2-campaign-forge。你是跨家族只读审计员，禁止修改任何文件，禁止启动 gamemd.exe，禁止逐条命令磨预算，请一次性读完全部证据后给出结论。所有文本无反引号。申请 50 轮，一次到位。

待审证据（均已落盘）：
- 卡 A：_r293/r293aa/cardA/report.txt 与 summary.json
- 卡 B：_r293/r293aa/cardB/report.txt 与 summary.json
- 主会话独立复算：_r293/r293aa/lead_recalc.py 与 lead_recalc.json（19 PASS 0 FAIL）
- 权威数据：ra2bench/gamemd.exe sha 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，_r281_lead/insn.tsv 1392706 行四列格式 地址 TAB 字节hex TAB 助记符 TAB 操作数。

审计任务（逐条给 CONFIRMED / REFUTED / PARTIAL，附你自己独立复算的数字或地址，禁止只复述）：

D1 在 insn.tsv 中写 0x89c2dc 的指令是否确实只有一条，是否为 42ac60 a3dcc28900 mov dword ptr [0x89c2dc], eax。注意写指令判据是方括号操作数出现在逗号之前，读指令出现在逗号之后。给出你复算的写指令数。

D2 读 0x89c2dc 的 mov 指令是否 63 条、imul 指令是否 162 条，合计 225 条。另有一条 add eax,0x89c2dc 把地址当立即数（VA 5a1001，字节 05dcc28900），给出你复算的三类计数。

D3 ra2bench/gamemd.exe 中裸字节 dc c2 89 00 是否恰好出现 227 次，其中 226 次是上述 225 条读写指令加 1 条 add 立即数的编码，另 1 次是否为 add eax,0x89c2dc 指令内部的立即数字节（file offset 0x1a1002，VA 0x5a1002），数据段引用是否为 0。

D4 用 capstone 精解 0x42ac56 到 0x42ac8b：dim 表达式是否确为 dword[eax+0xc] 加 dword[eax+8] 加 1 存入 0x89c2dc，随后 imul eax,eax 得 dim 平方，lea edi,[eax*4] 得 4 倍，push edi 后是否在 0x42ac70/0x42ac79/0x42ac82/0x42ac8b 四处调用 0x7c8e17。

D5 四个 0x7c8e17 的返回 eax 是否分别存入 esi+0x1c、esi+0x18、esi+0x24、esi+0x20，函数内是否存在对这些缓冲区的写循环或 rep stosd，四个缓冲区是否为独立同尺寸数组。

D6 全 insn.tsv 中 call 0x7c8e17 是否恰好 2832 条，文本匹配与 E8 rel32 字节解码（小端）是否一致。

D7 函数入口是否为 0x42ac00，eax 是否在 0x42ac52 由 mov eax,[esp+0xc] 装入，0x89c2dc 是否全表唯一写入点即初始化路径。给出你复算的直接调用者数量。

D8 另四处分配点 0x578e8b/0x57a0f1/0x5856e3/0x585d32 的尺寸表达式是否为 0x50 乘 dim 平方（80 倍），与本处 4 倍 dim 平方不一致。给出你复算的每处尺寸链关键指令。

输出写入 _r293/r293aa/audit/audit_report.md（纯文本无反引号）与 verdict.json（每条含 id 与 verdict 与 evidence）。禁止预估数字，所有结论必须可复算。若某条无法在 50 轮内独立复算，明确标 PARTIAL 并说明缺哪一步，禁止编造。