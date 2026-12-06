# Card A · R402 · 0x408610 RIFF/WAVE fmt 解析结果的对象落点追踪

你是 t628 本机 R17 静态逆向执行员。任务边界：仅做静态 PE/字节/反汇编取证，禁止启动 gamemd.exe，禁止整段 .text 开 md.detail=True 一次性 disasm（全段先用 disasm_lite 或 <=64KB 分块流式，命中后单独 detail），禁止运行期推断。

目标问题：R401 已证 0x408610 是 RIFF/WAVE fmt 解析器，0x4086c8 cmp eax,0x12 / 0x4086cb jae，fmt 分支清零 18 字节并写 [esi+2/+4/+8/+0xc/+0xe/+0x10] 六处 WAVEFORMATEX 字段；三处 E8 交叉引用 0x401837 / 0x407c51 / 0x7208b8 的上层入口分别是 0x4016f0 / 0x407b61 / 0x7207f5。本轮要回答：这三个上层入口调用 0x408610 时传入的解析结果对象（esi 或其来源）来自哪里，fmt 解析写出的 18 字节字段最终流向何处？能区分候选解释的观察：call 前 push 稳定堆对象或 this 指针且 call 后读其字段，则结果写入调用者对象或全局；若 call 使用栈缓冲且 call 后立即 rep movs/copy 或传给下一函数，则是临时解析转存；若三处来源一致（同即同一对象分配点或同一字段偏移）则为通用音频对象模型。

产物目录：/home/t628/projects/ra2-campaign-forge/_r402/lead/cardA/
输出文件：evidence.json、facts.md、commands.log（脚本放同目录，例如 forensic_a.py）。所有数字必须实测，禁止预估；证据含地址、hex 字节、反汇编、交叉引用、段映射或文件偏移校验、正反控。

一次取证纪律：用一条命令输出全部证据。建议 python3 + pefile + capstone 只读脚本，一次完成：PE hash/段表；三个上层入口 0x4016f0 / 0x407b61 / 0x7207f5 各自从入口到 call 0x408610 之间以及 call 后 ±0x80 的反汇编（detail 只对命中区间开）；识别 call 前给 0x408610 传参的寄存器/栈槽及其来源（lea/mov/HeapAlloc 结果/全局）；识别 call 后对同一对象的字段读取或 copy；统计三处传入来源是否一致；正反控（命中与未命中模式计数，例如检索对象分配调用与无关 memcpy）。

必须交付可复算结论：三处上层入口的传参来源逐条地址+字节+反汇编；18 字节结果落点裁决 H1=写入调用者稳定对象（给出对象来源或分配点）/ H2=栈临时缓冲转存（给出 copy 或后续消费点）/ H3=证据不足无法区分；列出已排除解释和仍缺证据，不得编造。

角色：执行员。模型：work/cn:hy4flash-free。请申请约 80 轮，取得可复算结果即交付。
