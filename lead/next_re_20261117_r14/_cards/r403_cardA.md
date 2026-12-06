# Card A · R403 · 0x407b61 上层入口 IStream 对象来源与 vtable 字段读法字节实证

你是 t628 本机 R17 静态逆向执行员。任务边界：仅做静态 PE/字节/反汇编取证，禁止启动 gamemd.exe，禁止整段 .text 开 md.detail=True 一次性 disasm（全段先用 disasm_lite 或 <=64KB 分块流式，命中后单独 detail），禁止运行期推断。

目标问题：R402 已证 0x408610 调用约定为 ecx=IStream*、edx=WAVE 头结构、栈传 BYTE** 输出槽；eax=0x7c9430 堆分配 WAVEFORMATEX*；0x407c5e/0x407c63 把返回值存入 [esi+0x9c] 稳定对象，0x7208dc 读取后 free。本轮要回答：0x407b61 上层入口里，传给 0x408610 的 ecx (IStream*) 来自哪里（参数/字段/全局/分配点）？esi 稳定对象的来源是什么？该 IStream 对象的虚表在何处被读取，具体是 +0x28/+0x24/+0x18 中哪几个虚方法被调用？

能区分候选解释的观察：
- 若 ecx 来自 [esi+字段] 且该字段在入口附近由外部参数写入，则 IStream 是调用者持有的对象，vtable 调用是接口方法；
- 若 ecx 来自直接 HeapAlloc/CoCreateStream 类调用结果，则对象由本函数创建；
- 若 call [reg+0x28] 等虚调用前有 mov reg,[ecx] 取 vtable，记录虚表基址装入链（可能来自全局已初始化指针）；
- 若虚偏移不存在（0 次命中），明确记 H3 并列出仍缺证据，不得编造。

产物目录：/home/t628/projects/ra2-campaign-forge/_r403/lead/cardA/
输出文件：evidence.json、facts.md、commands.log（脚本同目录，例如 forensic_a.py）。所有数字必须实测，禁止预估；证据含地址、hex 字节、反汇编、交叉引用、段映射/文件偏移校验、正反控。

一次取证纪律：用一条命令输出全部证据。建议 python3 + pefile + capstone 只读脚本，一次完成：PE hash/段表；从 0x407b61 入口到 0x407c63 及其后 0x80 字节的连续 detail 反汇编（只对命中区间开 detail）；逐条列出 call 0x408610 前 ecx/edx 的来源指令与 call 后 [esi+0x9c] 的写入/读取；扫描该区间内所有 ff 15 / ff 5x 间接调用（含 [reg+0x18]/[reg+0x24]/[reg+0x28]），给出地址+hex+反汇编；对 [esi] 取 vtable 的链记录 reg 与偏移；统计命中/未命中模式（如虚偏移出现次数、HeapAlloc 调用次数、[esi+0x9c] 引用次数）作为正反控。

必须交付裁决：H1=IStream 来自调用者对象字段且有明确 vtable 读法（给出地址+hex+虚偏移）；H2=IStream 由本函数创建/来自全局（给出分配点或全局地址）；H3=证据不足。列出最关键的 3-5 条字节证据与已排除解释。

角色：执行员。模型：work/cn:hy4flash-free。请申请约 80 轮，取得可复算结果即交付。
