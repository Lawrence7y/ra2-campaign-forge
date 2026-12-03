# R295G-B — 分配写回与容量字段消费点静态取证

## 身份与任务

你是 gamemd.exe 静态逆向执行员。只做本机静态取证。工作目录 /home/t628/projects/ra2-campaign-forge。输出实测地址、字节和计数，禁止预估。

语料：_r281_lead/insn.tsv 四列制表符（地址、字节、助记符、操作数），ra2bench/gamemd.exe（ImageBase 0x400000，.text 0x401000..0x7e038d），out/reverse/symbols.json。工具 python3 + pefile + capstone。防 OOM：全程只读 insn.tsv 文本，命中窗口每条不超过 64 字节，只有窗口单独开 capstone detail；禁止整段 .text detail 模式一次 disasm。所有脚本带 timeout 且收口无孤儿。

## 开局问题与判据

问题：三体初始化器 0x5c5a30/0x477be0/0x5c5a80 含有 call 0x7c8e17 分配链，容量参数呈 4*N。本轮追问：分配返回后是否写回对象字段（重点 [esi+4] 或 [edi+4]），且该字段在函数内或一层 callee 中是否被读取消费。

候选 H1：call 0x7c8e17 之后紧跟 mov [reg+4], eax 或等价写回（如 mov ecx,eax 后 mov [esi+4],ecx），且同函数或一层 callee 内出现对相同 reg+4 字段的读取（mov eax,[esi+4]、cmp [esi+4],imm 等），支持“容量字段写回并被消费”。候选 H2：只有栈槽写或只有写没有读，或者分配返回值经未知路径另作他用，静态不足以定型。区分观察：若 insn.tsv 中给出三体函数边界，逐条列出 call 0x7c8e17 地址、返回后 8 条指令内的写回、同函数/一层 callee 的字段读，并以 PE 字节复核，则 H1；否则 H2。

## 上游锚点（不要重复验证，仅作定位）

- 三体 0x5c5a30/0x477be0/0x5c5a80 各 27 指令、归一化差异 0，同族 vt 特化；首 ret 条件 [esp+4]!=0 且 [esp+0xc]!=0。
- 第二 ret 两路径由第二条 je 与 shl/push/call 0x7c8e17/add/mov 分配链（4*[esp+4]）区分。
- vt 写在 0x5c5a48，不是 0x5c5a4e。
- 工厂 0x5d82b0 20 指令唯一 push 0x344，不直接写全局槽。

## 一次脚本必须完成的事项

T1. 从 insn.tsv 提取三个函数 0x5c5a30、0x477be0、0x5c5a80 的完整指令窗（入口到首个 ret），逐体输出指令条数、边界地址、call 0x7c8e17 次数。正控：每体必须出现 call 0x7c8e17；反控：0x83efd0 不在这三体窗口内。

T2. 对每个 call 0x7c8e17，列出调用点前后各 8 条指令（地址+字节+指令），逐条标注写回候选：mov [reg+4],eax、mov reg2,eax 后 mov [reg+4],reg2、add [reg+4],eax 等；同时区分 [esp+4] 栈槽与 [esi+4]/[edi+4] 对象字段。输出写回候选总数与类型分布。

T3. 对 T2 中每个对象字段写回候选，在同一函数窗扫描对该字段的读取，并对该函数直接 call 目标做一层展开（只展开目标函数入口到首个 ret），列出读取地址+字节+指令。若没有读取，明确写零读取；若只有栈槽写，明确写栈槽不是对象字段。正控：已证 0x5c5a48 vt 写不得被误判为容量写回；反控：push 0x344 不得被误判为 [esp+4] 字段写。

T4. 从 PE 原始字节独立复核 T2/T3 中所有命中地址各 16 字节窗口：给文件偏移、十六进制字节串、capstone 反汇编文本；核对 insn.tsv 一致。给命中总数、PE 窗口总数、一致条数；任何不一致逐条列出。

T5. 给 H1/H2 裁决。若 H1，列出每条写回-消费证据链；若 H2，列出缺失证据类型，禁止把运行期容量值或对象身份写进结论。

## 纪律

- 脚本写 _r295g/b/cardB.py，输出写 _r295g/b/cardB.txt。报告全 LF，无反引号字符，数字先实测再填。
- 一次脚本完成全部取证，报告含每个 T 项独立小节、正反控、脚本自测与总结。
- 不碰门禁脚本，不读 harness/server.py/re_guardian.py/re-tool 源码，不做动态取证。
