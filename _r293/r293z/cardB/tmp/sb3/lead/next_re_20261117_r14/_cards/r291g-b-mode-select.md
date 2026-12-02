# R291G-B — 六次 Initializer 工厂调用的类型选择条件独立核验

身份：exec，家族 hy4，provider magpie-anthropic，model work/cn:hy4flash-free。申请 80 轮，取得可复算结果即交付。

工作目录：/home/t628/projects/ra2-campaign-forge
只读语料：_r281_lead/insn.tsv（4 列制表符 p0=hex 地址 p1=字节 p2=助记符 p3=操作数）；out/reverse/symbols.json
二进制：ra2bench/gamemd.exe（ImageBase 0x400000，.text RVA/原始偏移 0x1000）
工具：python3 + pefile + capstone 5.0.7

防 OOM 硬红线：全段统计只用 insn.tsv 文本扫描；detail=True 只对少数命中地址的 64 字节窗口开启；禁止整段 .text 一次性 disasm；命令带 timeout。

## 开局问题与判据

R291E/F 已闭合：0x5d7ce0 内六次调用 0x5d7590，每次前 0x15 字节写入一个 Initializer 派生虚表常量，进而经 0x5d79d0 的 slot+4 调 six Create 工厂。本卡独立问：这六次调用由什么条件选择，是否构成互斥的游戏模式选择开关。
候选 H1：六次调用在同一函数 0x5d7ce0 中受同一状态源（如某个全局/成员字段的 switch 或比较链）控制，按模式互斥选择一路。
候选 H2：六次调用无条件顺序执行，分别初始化六个不同容器，不存在互斥选择。
区分观察：反汇编 0x5d7ce0 全函数，统计六个 call 0x5d7590 之前的最近条件跳转与比较指令。若每个 call 前存在指向公共状态字段的条件跳或间接跳表，H1 成立；若六个 call 处于直线顺序执行且中间无条件跳转越过其他分支，H2 成立。

## 需要一次脚本算完并输出的事项

T1. 读 PE 复核 sha256/ImageBase；从 insn.tsv 抽取函数 0x5d7ce0..0x5d7ec0 全部指令，输出边界、指令数、六个 call 0x5d7590 的地址、六个虚表常量写入指令地址，检查是否与 R291F 的 0x5d7d45/0x5d7d6c/0x5d7d98/0x5d7dc4/0x5d7df0/0x5d7e1c 一致。正控：call 恰好 6 条；反控：以 0x5d7d00 作为错误起点应无法对齐六个常量。
T2. 对六个调用点各自回溯到前一个条件跳转（je/jne/jz/jnz/cmp/test 等）和前一个标签目标，输出每个 call 前 16 条指令的精简清单；统计每个 call 前最近的比较指令所读的操作数（寄存器/内存偏移/全局地址）。正控：cmp/test 指令在六段中应可枚举；反控：若宣称某 call 无条件，应能展示从前一个 call 到它之间无任何条件跳转。
T3. 检查 0x5d7ce0 是否存在间接跳转（jmp dword ptr/寄存器）或跳表（相邻 dword 形成地址序列），若有则从 PE 读取表内容，输出目标地址集合并与六个 call 地址比较。正控：跳表目标落在六个调用点或紧邻前置块；反控：在 0x5d7ce0 外随机偏移读取同型 dword 不得形成六个合法目标。
T4. 对 T2 识别的关键比较和 T3 的跳表项地址，单独开 detail=True 的 64 字节窗口反汇编确认语义；输出比较字段的读取基址（寄存器/全局符号），如能映射到 symbols.json 则给出名称，否则如实标注未映射。正控：detail 文本与 TSV 文本一致；反控：不把全局地址 0x7ee184（虚表常量）误判为状态字段。
T5. 对 H1/H2 裁决，给出选择条件表（调用点、虚表常量、模式、控制流证据、是否互斥），明确仍不可静态确定的部分。禁止把静态推断写成运行时已验证。

## 纪律

- 一次脚本完成全部取证，脚本写 _r291/r291g/cardB.py，输出写 _r291/r291g/cardB.txt；报告必须含正反控、脚本自测，每个 T 项独立小节。
- 卡面与报告禁止反引号字符；数字先实测再填。
- 不碰门禁脚本，不读 harness/server.py/re_guardian.py/re-tool 源码，不做动态取证。
