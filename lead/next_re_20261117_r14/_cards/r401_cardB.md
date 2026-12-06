# Card B · R401 · HeapAlloc/HeapReAlloc 路径中 0x12 数量纲独立审计

你是 t628 本机 R17 静态逆向审计员。任务边界：仅做静态 PE/字节/反汇编取证，禁止启动 gamemd.exe，禁止整段 .text 开 md.detail=True 一次性 disasm（全段先用 disasm_lite 或 <=64KB 分块流式，命中后单独 detail），禁止运行期推断。

背景：R400 已证 IAT 0x7e1278=HeapAlloc、0x7e12a4=HeapReAlloc，FF15 调用点 HA5/HR2；push esi 对齐值落在 dwBytes，0x7d337b imul 先算字节数再 16 对齐，裁决 H1 字节数。R401 需独立检验：这些证据是否足以排除 0x12 为元素数/计数？是否存在把 0x12 当作元素个数再乘元素大小的反证？重点找 FF15 调用点附近对 dwBytes 的写入链、乘法/移位/加法比例因子、以及 0x12 相关值的直接来源。

目标问题：在 HeapAlloc/HeapReAlloc 的静态调用边界上，0x12 或 18 以什么单位进入 dwBytes？能区分候选解释的观察是：push 到 dwBytes 的寄存器在入口处是否来自 imul/shl/lea 的字节数计算，还是来自未缩放的计数；0x12 是否参与任何 scale factor；是否存在 18*N 或 N/18 的反向变换。

产物目录：/home/t628/projects/ra2-campaign-forge/_r401/lead/cardB/
输出文件：evidence.json、facts.md、commands.log（如有脚本也放该目录）。数字必须实测，禁止预估；证据含地址、hex、反汇编、IAT 解析、段映射校验、正反控。

一次取证纪律：优先用一条命令输出全部证据。建议用 python3 + pefile + capstone 写只读脚本，一次完成：PE hash/段表；IAT 0x7e1278/0x7e12a4 的字节与 thunk 解析；每个 FF15 调用点前后 0x100 字节反汇编；从调用点回推 dwBytes 的数据流（push 来源寄存器、最近写入、是否乘法/shl/lea scale）；搜 0x12 或 18 的立即数出现位置及上下文；统计 18*N 或 N/18 模式；正反控。

必须交付裁决：H1=字节数证据充分 / H2=元素数仍有支持 / H3=无法区分；并列出最关键的 3-5 条地址+字节证据。若证据不能区分，明确列出仍缺证据，不得编造。

角色：执行员。模型：work/cn:hy4flash-free。请申请约 80 轮，取得可复算结果即交付。
