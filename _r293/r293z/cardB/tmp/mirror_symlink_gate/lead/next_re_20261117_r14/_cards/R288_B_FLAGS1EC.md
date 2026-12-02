# R288-B-FLAGS1EC — +0x1ec / +0x1ed 双字节的写站点、构造器归属与类名判定

## 身份与任务

你是 gamemd.exe 静态逆向执行员（只读静态，禁止启动 exe）。工作目录 /home/t628/projects/ra2-campaign-forge。工具：python3 + pefile + capstone。二进制 ra2bench/gamemd.exe，ImageBase 0x400000。

指令转储：_r281_lead/insn.tsv，4 列制表符分隔：p[0]=地址 p[1]=字节 p[2]=助记符 p[3]=操作数，共 1392706 行。禁止重扫全段（防 OOM 红线：不得对整段 .text 开 detail=True）；看函数体只对已知地址开 <=0x400 字节小窗口。

段布局：.text VA 0x401000 vsize 0x3df38d raw 0x1000；.rdata VA 0x7e1000 raw 0x3e1000；.data VA 0x812000 vsize 0x367be4 raw 0x412000 rawsize 0x6c000（原始数据只到 VA 0x87e000，其后为运行期零填充 BSS）。

## 已知上游锚点（不要重复验证）

- 0x50b6f0 的语义：返回 ([ecx+0x1ec]!=0) || ([ecx+0x1ed]!=0)（当全局 [0xa8b238]==0 时；否则 jne 0x50b716 走另一分支）。
- 0x50b6f0 静态调用点 217 处。
- 主会话实测的 +0x1ec 写站点基准（13 个）：0x4f56e5 byte bl、0x50a5f4 byte 0、0x5f7134 dword ebx、0x5f8bea dword ebp、0x5f92b5 dword eax、0x6112ec dword eax、0x64c9f4 byte 0、0x665916 dword ebp、0x669805 dword eax、0x6880ad byte 1、0x6881b1 byte 0、0x68ad0c byte 1、另有若干。+0x1ed 写站点基准 5 个：0x4f56eb byte bl、0x500bdd byte al、0x50a5fb byte 0、0x68810f byte 1、0x68ad18 byte 1。
- +0x1ec 总引用 173、+0x1ed 总引用 67（正则 [reg + 0x1ec] / [reg + 0x1ed]，reg 不含 esp）。

## 你要实测并给出的四件事

T1. 两个偏移的写站点全表（独立口径，需与上游基准比对）。一次扫描 insn.tsv，给出 +0x1ec 与 +0x1ed 各自：总引用数、写站点数、逐站点（地址 + 字节 + 助记符 + 操作数 + 所在函数起址）。函数起址判据写清（向前最近的 push ebp/mov ebp,esp 序对或前一条 ret 的地址与字节）。若你的计数与上游基准不同，逐条列出差异站点并说明是正则口径差还是基准错。

T2. 构造器归属（本卡核心）。对 T1 中「写入常量 0 或 1」的站点，判定其所在函数是否为某个类的构造器：判据是该函数体在偏移 +0 写入一个 .rdata/.data 里的 vtable 地址（形如 mov dword ptr [reg], imm32 或 mov dword ptr [abs], imm32，且该 imm32 指向 .rdata 或 .data 的 vtable 区），并用 RTTI 解析该 vtable 的类名（vtable-4 处 dword = COL 指针；COL+0xc = TypeDescriptor 指针；TypeDescriptor+8 = 名字串，形如 .?AV...@@）。输出：每个命中构造器的 地址 / vtable 地址 / 类名 / 该构造器写 +0x1ec 与 +0x1ed 的站点与写入值。若同一构造器同时写两个字节，必须明确指出。

T3. 0x6880ad / 0x68810f / 0x6881b1 三点是否同一函数、是否同一类。给出：三点所在函数起址（判据字节）、函数总指令数（到第一个 ret）、该函数写入的 vtable 地址与类名、三点各自前后 6 条上下文指令（地址+字节+助记符+操作数）、以及三点是否位于同一个标志置位/清除的配对结构内（写出配对的跳转指令地址与字节）。同样处理 0x68ad0c / 0x68ad18。

T4. 正反控。
正控1：0x50b6f9 的字节应为 8a 81 ec 01 00 00（mov al,[ecx+0x1ec]），实测。
正控2：0x50b703 的字节应为 8a 81 ed 01 00 00（mov al,[ecx+0x1ed]），实测。
反控1：+0x1ee 与 +0x1eb 两个非字段偏移的引用数（预期显著小于 0x1ec/0x1ed），给数字与前 3 个站点。
反控2：若把 [reg+0x1ec] 的 dword 写站点（0x5f7134 等）解释为字节字段写，会与 T1 的字节写站点冲突；请给出 0x5f7134 所在函数写入的 vtable/类名，说明它是另一个类的同名偏移复用（若是），给出该类名。这一条是判断「0x1ec 是否被多个类共用偏移」的直接证据，必须给出明确结论与反例地址。

## 纪律

- 每条结论给地址（0x 前缀）+ 字节序列。
- 一条命令输出全部证据：脚本写 _r288b/cardB.py，输出写 _r288b/cardB.txt，报告末尾给 TOTAL/PASS/FAIL。
- 只读：不得修改 STATUS_BOARD.md / R14_COMMON.md / LEAD_LOCK / GOAL_THREE_TARGETS_20261018.md / check_disc.py / FACT_INDEX* / _cards 以外的任何库文件。
- 不读 harness / server.py / re_guardian.py / re-tool 源码。
- 卡面与报告中不要出现反引号字符。
