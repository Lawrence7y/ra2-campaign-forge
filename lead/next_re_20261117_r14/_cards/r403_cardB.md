# Card B · R403 · 0x7208b8 后 WAVEFORMATEX 释放链与 BYTE 输出槽数据流字节实证

你是 t628 本机 R17 静态逆向审计员。任务边界：仅做静态 PE/字节/反汇编取证，禁止启动 gamemd.exe，禁止整段 .text 开 md.detail=True 一次性 disasm（全段先用 disasm_lite 或 <=64KB 分块流式，命中后单独 detail），禁止运行期推断。

背景：R402 已证 0x7208b8 调用 0x408610，返回 WAVEFORMATEX* 堆对象；0x7208dc 读取某对象字段后 free；栈 BYTE** 输出槽由 0x408610 写入。R401 已证 fmt 分支清零 18 字节并写六个字段。

目标问题：0x7208b8 调用返回后，BYTE** 输出槽里的指针与 WAVEFORMATEX* 各自如何被消费？具体回答：0x7208b8 至 0x7208dc 之间对输出槽的读取/写入有哪些？0x7208dc 读取并 free 的到底是 WAVEFORMATEX* 还是 BYTE*（依据字段偏移和 free 调用约定）？0x408560（若存在）计算尺寸和 0x7c9380 释放链是否在路径上？

能区分候选解释的观察：
- 若输出槽解引用后传给数据长度计算或写 chunk 的调用，且 free 的是 [esi+0x9c] 处 18 字节结构，则 H1=两对象分离，WAVEFORMATEX* 由稳定对象持有后释放；
- 若 free 的是输出槽解引用得到的 BYTE*，且 WAVEFORMATEX* 无释放，则 H2=结构泄漏或生命周期不同；
- 若路径不存在/证据不足，记 H3 并列明仍缺证据。

产物目录：/home/t628/projects/ra2-campaign-forge/_r403/lead/cardB/
输出文件：evidence.json、facts.md、commands.log（脚本同目录，例如 forensic_b.py）。数字必须实测，禁止预估；证据含地址、hex 字节、反汇编、交叉引用、段映射校验、正反控。

一次取证纪律：用一条命令输出全部证据。建议 python3 + pefile + capstone 只读脚本，一次完成：PE hash/段表；0x7208b8 前后各 0x80 字节及至 0x7208dc 的连续 detail 反汇编；逐条列出栈输出槽（由 call 前 push 的地址确定）在 call 后的读写指令；识别 free/HeapFree 调用点（call 目标与 IAT），回推其参数来自哪个字段或栈槽；检查 0x408560 与 0x7c9380 是否在该路径（地址是否存在、是否被 call/jmp 引用）；统计输出槽引用次数、free 调用次数、[esi+0x9c] 读取次数作为正反控。

必须交付可复算裁决：H1/H2/H3 三选一，给出最关键的 3-5 条地址+hex 证据，列出已排除解释和仍缺证据，不得编造。

角色：执行员。模型：work/cn:hy4flash-free。请申请约 80 轮，取得可复算结果即交付。
