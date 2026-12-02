# R291G-A — 六种游戏模式对象的 Plus0x28 写入站点静态定位

身份：exec，家族 hy4，provider magpie-anthropic，model work/cn:hy4flash-free。申请 80 轮，取得可复算结果即交付。

工作目录：/home/t628/projects/ra2-campaign-forge
只读语料：_r281_lead/insn.tsv（4 列制表符 p0=hex 地址 p1=字节 p2=助记符 p3=操作数）；out/reverse/symbols.json
二进制：ra2bench/gamemd.exe（ImageBase 0x400000，.text RVA/原始偏移 0x1000）
工具：python3 + pefile + capstone 5.0.7

防 OOM 硬红线：全段统计只用 insn.tsv 文本扫描；detail=True 只对少数命中地址的 64 字节窗口开启；禁止整段 .text 一次性 disasm；命令带 timeout。

## 开局问题与判据

R291F 已闭合六种游戏模式对象虚表：0x7ee184 MultiplayerBattle / 0x7ee50c ManBattle / 0x7ee6fc Siege / 0x7ee814 UnholyAlliance / 0x7ee424 FreeForAll / 0x7ee27c MPCooperative，均由对应构造函数 0x5c0dd0/0x5c6150/0x5ca630/0x5cb3a0/0x5c5ce0/0x5c1470 安装在对象偏移 0。本卡问：这些对象的 +0x28 字段究竟在哪里写入。
候选 H1：+0x28 在各构造函数内被直接写入，写入值为某种模式标志或子对象指针。
候选 H2：+0x28 由对象工厂返回后经外部初始化函数写入，构造函数只装虚表。
区分观察：在六个构造函数体（至首个 ret）中枚举 mov 类写操作，若存在目的寻址含 +0x28 且目的基址拟合对象指针（如 ecx/esi/edi/eax 保存 this），H1 成立；若六者均无写 +0x28，继续查直接调用者的返回后写站点，判定 H2 或不可静态确定。

## 需要一次脚本算完并输出的事项

T1. 读 PE 并复核 sha256/ImageBase；从 insn.tsv 按地址区间抽取六个构造函数 0x5c0dd0/0x5c6150/0x5ca630/0x5cb3a0/0x5c5ce0/0x5c1470 的指令，以已知函数起点和下一个函数起点或首个 ret 为边界，输出每个函数的边界、指令数、ret 数量、是否出现目的含 0x28 的 mov 写。正控：已知每个构造函数起点第一条非空指令应为 55 push ebp 或 83ec/81ec 类栈操作（以实测为准，若不符如实记录）；反控：非构造函数区间 0x5d7590..0x5d7cc8 按同一算法不得误报为这六个构造函数。
T2. 对每个构造函数体，逐条筛出写内存且目的操作数文本含 0x28 的指令（mov/movd/movq 等），输出地址、字节、完整文本、目的和源操作数；若目的含 +0x28 但基址不是对象指针，明确标记“非对象基址候选”。同时输出每个函数装虚表的指令地址（写 0x7ee184 等六个虚表常量到对象 0 偏移的指令）作为锚点。正控：六个虚表常量各至少命中 1 条写指令；反控：在构造函数体内按同样模式搜 0xdeadbeef 不得命中任何指令。
T3. 若 T2 未找到对象基址 +0x28 写，扫描六个工厂 0x5d8170/0x5d81b0/0x5d81f0/0x5d8230/0x5d8270/0x5d82b0 以及六个调用点 0x5d7d5a/0x5d7d86/0x5d7db2/0x5d7dde/0x5d7e0a/0x5d7e36 所在函数 0x5d7ce0..0x5d7ec0，列出紧随 call 0x5d7590 之后 8 条指令内目的含 +0x28 的写指令（若存在）。正控：call 0x5d7590 应有 6 条，按地址排序；反控：0x5d8110 区间不得伪造工厂。
T4. 对 T2/T3 找到的每条候选写指令，单独开 detail=True 的 64 字节窗口反汇编确认操作数顺序（Intel 语法目的在前），并输出该地址前后 3 条指令的上下文；对构造函数起点 8 条指令单独开 detail 反汇编，验证 this 指针所在寄存器。正控：detail 文本与 TSV 文本一致；反控：在 0x7ee184+3 的错位地址读 dword 不得等于 0x7ee184。
T5. 对 H1/H2 裁决，给出最终写入站点表（地址、函数、目的、源、是否对象基址、证据等级），明确哪些仍不能静态确定。禁止把静态推断写成运行时已验证。

## 纪律

- 一次脚本完成全部取证，脚本写 _r291/r291g/cardA.py，输出写 _r291/r291g/cardA.txt；报告必须含正反控、脚本自测，每个 T 项独立小节。
- 卡面与报告禁止反引号字符；数字先实测再填。
- 不碰门禁脚本，不读 harness/server.py/re_guardian.py/re-tool 源码，不做动态取证。
