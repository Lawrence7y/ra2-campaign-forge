# Card A · R406 · 0x408610 内 [esi+8] 到 [ebx+0x14] 数据流与 WAVEFORMATEX 字段偏移字节实证

你是 t628 本机 R17 静态逆向执行员。仅做静态 PE/字节/反汇编取证，禁止启动 gamemd.exe，禁止整段 .text 开 md.detail=True 一次性 disasm（全段用 disasm_lite 或 <=64KB 分块流式，命中地址单独 detail），禁止运行期推断。数字必须实测，禁止预估。

目标问题：R405 已证 0x408610 内 0x408795 mov eax,[esi+8] 后的 0x408798 mov [ebx+0x14],eax（另有 0x4087b6/0x4087c3 两次覆写）把 [ecx+0x14] 缓存槽写成"WAVEFORMATEX 派生整数"。但 [esi+8] 究竟是 WAVEFORMATEX 的哪个字段？本轮要独立回答：这段 fmt 分支里 esi 指向的 18 字节缓冲的 +8 偏移对应 WAVEFORMATEX 的哪个命名字段（按偏移布局解析，不要猜测符号表没有给出的名称），以及 0x4087b6/0x4087c3 两次覆写分别是什么算术。

能区分候选解释的观察：
- 0x4086cd push 0x12 / 0x4086cf call 0x7c9430 / 0x4086d4 mov esi,eax 是 18 字节 WAVEFORMATEX 缓冲；0x40875a..0x4087ad 内凡 mov reg,[esi+imm] 的 imm 都是该结构的字段偏移。若 [esi+8] 与 [esi+4] 分别落在 WAVEFORMATEX 的 nSamplesPerSec 与 nAvgBytesPerSec 常见偏移，则 H1=标准 WAVEFORMATEX 布局，给出每个 imm 的字段映射依据（仅按结构偏移推导，不读源码不猜符号）。
- 若 0x4087b6 覆写的是 eax=([ebx+0x10]*[esi+2])*[esi+4] 的乘积、0x4087c3 在 ecx==1 或 2 时再 sar eax,2，则 H2=该缓存槽存的是"字节率/4 的派生整数"，需给出完整乘法链和每条指令地址+hex。
- 若 esi 实际不是 WAVEFORMATEX 而是别的 18 字节结构（依据后续字段用法），则 H3，列反证；证据不足列 H4 并说明缺什么，不得编造。

产物目录：/home/t628/projects/ra2-campaign-forge/_r406/carda/
输出文件：evidence.json、facts.md、commands.log（脚本同目录，例如 forensic_a.py）。

一次取证纪律：一条命令输出全部证据。建议 python3 + pefile + capstone 只读脚本，一次完成：PE sha256/段表；0x4086c4..0x4087c6 区间 detail 反汇编逐条列出，精确标注 mov reg,[esi+imm] 与 mov [ebx+imm],reg 及算数指令；精确读取每个关键地址 hex 字节与反汇编文本；全段 <=64KB 分块 lite 扫描统计 call 0x7c9430 次数与 [esi+8] 字节编码 8b4608 在 .text 的命中次数作为交叉引用；正控为 0x4086cd/0x4086cf/0x4086d4/0x408795/0x408798/0x4087b6/0x4087c3 的 hex 必须实测匹配，反控为相邻伪造地址 0x408796 的解码不应是 mov eax,[esi+8]。

必须交付可复算裁决：H1/H2/H3/H4 四选一，给出最关键 3-5 条地址+hex 证据，列出已排除解释与仍缺证据。符号或字段名义只有在 out/reverse/symbols.json 有明确命中时才可写，否则只写"偏移 +8 的数值来源链"，禁止猜测符号表未给出的名称。

角色：执行员。模型：work/cn:hy4flash-free。请申请约 80 轮，取得可复算结果即交付。
