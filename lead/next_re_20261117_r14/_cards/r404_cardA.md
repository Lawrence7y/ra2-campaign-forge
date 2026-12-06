# Card A · R404 · IStream 字段 [esi+0x7c] 写入点与 vtable 基址来源字节实证

你是 t628 本机 R17 静态逆向执行员。任务边界：仅做静态 PE/字节/反汇编取证，禁止启动 gamemd.exe，禁止整段 .text 开 md.detail=True 一次性 disasm（全段先用 disasm_lite 或 <=64KB 分块流式，命中后单独 detail），禁止运行期推断。

目标问题：R403 已证 0x407c4c mov ecx,[esi+0x7c] 得到 IStream*，0x407c6b mov eax,[ecx] 取 vtable，0x407c6e call [eax+0x28] 虚调用，0x407c63 把 0x408610 返回的 WAVEFORMATEX* 存 [esi+0x9c]。本轮要回答：在 0x408610 调用之前，[esi+0x7c] 这个 IStream* 字段究竟在何处被写入（入口参数、全局指针、分配点还是别的字段搬运）？调用 0x407c6b 时 eax 处的 vtable 基址来自哪条明确的装载链？esi 稳定对象自身又来自哪个参数或寄存器？

能区分候选解释的观察：
- 若在 0x407b61 入口至 0x407c4c 之间出现 mov [esi+0x7c],reg 或等价写，且 reg 来自入口参数/全局读取，则 H1=调用者持有对象字段装配，给出写入地址+hex+来源指令；
- 若字段在本函数范围内从未被写、仅从 [esi+0x7c] 读出，则 H2=对象由更上层构造，本函数只消费，需给出遍历范围与写入命中为 0 的反证；
- 若发现 HeapAlloc/CoCreateStream 类分配点把结果写入该字段，则 H3=本函数创建对象，给出分配调用地址；
- 若证据不足以区分，记 H4 并列明仍缺证据，不得编造。

产物目录：/home/t628/projects/ra2-campaign-forge/_r404/lead/cardA/
输出文件：evidence.json、facts.md、commands.log（脚本同目录，例如 forensic_a.py）。数字必须实测，禁止预估；证据含地址、hex 字节、反汇编、交叉引用、段映射校验、正反控。

一次取证纪律：用一条命令输出全部证据。建议 python3 + pefile + capstone 只读脚本，一次完成：PE hash/段表；从 0x407b61 入口到 0x407c6e 及其后 0x80 字节的连续 detail 反汇编（只对命中区间开 detail）；逐条列出所有对 [esi+0x7c]、[esi+0x9c]、[esi] 的读写指令（地址+hex+反汇编），区分读与写；检查 0x407c6b mov eax,[ecx] 之前 ecx 的最后一次赋值链；统计该区间内 HeapAlloc/CoCreateStream 类调用次数、[esi+0x7c] 写入次数、[esi+0x7c] 读取次数作为正反控。全段交叉引用扫描若需要必须 disasm_lite 或分块流式。

必须交付可复算裁决：H1/H2/H3/H4 四选一，给出最关键的 3-5 条地址+hex 证据，列出已排除解释和仍缺证据，不得编造。

角色：执行员。模型：work/cn:hy4flash-free。请申请约 80 轮，取得可复算结果即交付。
