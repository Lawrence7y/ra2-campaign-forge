# Card B · R407 · 0x408610 内 [ebx+0x10] 初值与 0x4087c3 sar 分支语义字节实证

你是 t628 本机 R17 静态逆向执行员。仅做静态 PE/字节/反汇编取证，禁止启动 gamemd.exe，禁止整段 .text 开 md.detail=True 一次性 disasm（全段用 disasm_lite 或 <=64KB 分块流式，命中地址单独 detail），禁止运行期推断。数字必须实测，禁止预估。

目标问题：R406 已证 0x408610 fmt 分支中 0x40879b mov eax,[ebx+0x10] 与 0x40879e imul eax,edx、0x4087a1 mov ecx,[esi+4]、0x4087aa imul eax,ecx、0x4087b6 mov [ebx+0x14],eax 构成覆写链，随后 0x4087b3 cmp ecx,1 / 0x4087bb cmp ecx,2 命中则 0x4087c0 sar eax,2 再 0x4087c3 写回。本轮独立追问：(1) [ebx+0x10] 在 0x408610 入口到 0x40879b 之间的初值来源，是 fmt 分支计算出的字段、函数参数还是已缓存值；(2) sar eax,2 触发条件 ecx==1 或 2 究竟对应 WAVEFORMATEX 的 wFormatTag 还是 nChannels 字段（严格按偏移与写入链推导，符号表无命中不得猜名）。能区分候选解释的观察：若 [ebx+0x10] 在 0x40875a..0x40879b 之间存在直接 mov [ebx+0x10],reg 或等价算术回写，则 H1=本函数内缓存的中间值；若该偏移仅被读取且来自 0x407b61 等调用者初始化，则 H2=外部传入对象字段；证据不足列 H3。若 ecx 在 0x4087a1 由 [esi+4] 装入且 0x4087b3/0x4087bb 只比较该 ecx，则 H4=触发条件来自 WAVEFORMATEX +4 字段（标准布局为 nSamplesPerSec 槽，但字段名仅作布局对照）；若比较前 ecx 被改写，则 H5=其他来源；证据不足列 H6。禁止凭常识把 cmp 1/2 直接等同于 PCM/ADPCM，必须给出字节级理由或明确写无法定性。

产物目录：/home/t628/projects/ra2-campaign-forge/_r407/cardb/
输出文件：evidence.json、facts.md、commands.log（脚本同目录，例如 forensic_b.py）。

一次取证纪律：一条命令输出全部证据。建议 python3 + pefile + capstone 只读脚本一次完成：PE sha256/段表/ImageBase；0x408610 函数入口到 0x4087d0 逐条 detail 反汇编，重点列出所有对 [ebx+0x10]/[ebx+0x14] 的读写地址+hex+disasm，以及 ecx/edx/eax 在 0x40878e..0x4087c6 的完整数据流；精确读取 0x40875a、0x40876a、0x40878e、0x40879b、0x40879e、0x4087a1、0x4087aa、0x4087b3、0x4087b6、0x4087bb、0x4087c0、0x4087c3 的 hex 与反汇编；在 0x408610..0x4087d0 内统计 894310 / 894314 两编码出现次数；用 <=64KB 分块 lite 扫描 .text 统计 894310（mov [ebx+0x10],eax 家族）与 894314 全段出现次数作为交叉引用（仅统计不整段 detail）；正控为 0x40879b/0x4087a1/0x4087b3/0x4087c0/0x4087c3 hex 必须实测匹配，反控为伪造地址 0x40879c 的解码不应是 mov eax,[ebx+0x10]。

必须交付可复算裁决：H1/H2/H3 之一加 H4/H5/H6 之一，给出最关键 3-5 条地址+hex 证据，列出已排除解释与仍缺证据。符号或字段名只有在 out/reverse/symbols.json 有明确命中时才可写，否则只写静态地址与字节事实。所有数字先实测再填，禁止预估。

角色：执行员。模型：work/cn:hy4flash-free。请申请约 80 轮，取得可复算结果即交付。
