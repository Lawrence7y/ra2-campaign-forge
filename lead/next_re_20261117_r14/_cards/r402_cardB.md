# Card B · R402 · HeapReAlloc IAT 0x7e12a4 调用点字节边界与 dwBytes 来源独立审计

你是 t628 本机 R17 静态逆向审计员。任务边界：仅做静态 PE/字节/反汇编取证，禁止启动 gamemd.exe，禁止整段 .text 开 md.detail=True 一次性 disasm（全段先用 disasm_lite 或 <=64KB 分块流式，命中后单独 detail），禁止运行期推断。

背景：R401 已证 0x4086cd push 0x12 之后 0x4086cf call 0x7c9430 → 0x7c9442 → 0x7c946e，0x7c94a4 add esi,0xf / and esi,~0xf 完成 16 对齐，0x7c94b3 ff15 经 IAT 0x7e1278 调 HeapAlloc；IAT 0x7e12a4 为 HeapReAlloc。本轮要独立检验：IAT 0x7e12a4 的 FF15 调用点在 .text 中的字节边界、参数压栈顺序与 dwBytes（arg2）来源，是否和 HeapAlloc 路径一样把对齐后的 esi 作为字节数；0x12 或 18 是否在该路径上被当作元素计数后再乘比例因子。能区分候选解释的观察：FF15 前压入 dwBytes 的寄存器若来自 add/and 16 对齐或 imul/shl/lea 字节计算，则 H1 字节数成立；若来自未缩放的 0x12 计数且存在后续乘法，则 H2 元素数仍有支持；若两路径参数语义不同则记 H3。

产物目录：/home/t628/projects/ra2-campaign-forge/_r402/lead/cardB/
输出文件：evidence.json、facts.md、commands.log（脚本放同目录，例如 forensic_b.py）。数字必须实测，禁止预估；证据含地址、hex、反汇编、IAT 解析、段映射校验、正反控。

一次取证纪律：用一条命令输出全部证据。建议 python3 + pefile + capstone 只读脚本，一次完成：PE hash/段表；解析 IAT 0x7e1278 与 0x7e12a4 的 thunk 段字节与导入名；全 .text 用 disasm_lite 扫描定位所有 FF15 目标指向 0x7e12a4 的调用点（记录每个地址与前后 0x60 字节 raw hex），对命中点单独 detail 反汇编；对每个调用点回推压栈序列中 dwBytes 来源寄存器，追踪最近一次写入是否 add 0xf/and ~0xf、imul、shl、lea scale；统计 0x12 立即数在本路径出现次数与上下文；对照 HeapAlloc 路径 0x7c94a4/0x7c94b3 做一致性检查；正反控（命中与未命中模式计数）。

必须交付可复算裁决：H1=HeapReAlloc dwBytes 与 HeapAlloc 同为字节数且证据充分 / H2=元素计数仍有支持 / H3=无法区分；列出最关键的 3-5 条地址+hex 证据及仍缺证据，不得编造。

角色：执行员。模型：work/cn:hy4flash-free。请申请约 80 轮，取得可复算结果即交付。
