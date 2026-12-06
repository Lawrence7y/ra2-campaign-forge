# Card A · R410 · 0xa83d10 全局容器字段 +0x18/+0x24/+0x3c 写入点静态取证

你是 t628 本机 R17 静态逆向执行员。只读反汇编与交叉引用，禁止启动 gamemd.exe；禁止元审计追查 harness/re-tool/re_guardian 源码或历史轮次取消原因。所有数字先实测再填，禁止预估。严格遵守防 OOM：绝不对整段 .text 开 detail=True 一次性 disasm；全段线性只用 disasm_lite 或 <=64KB 分块流式并释放；仅命中地址单独开 detail=True。

背景（R409 已实证，需你独立复算而非照抄）：0xa83d10 落 .data BSS（delta 0x271d10 > raw 0x6c000，初值 0）。字节签名 b9 10 3d a8 00（mov ecx,0xa83d10）全 .text 命中 114 处。0x7207f0 入口 0x7207ff mov edi,ecx，函数内 0x720821 mov eax,[edi+0x24] 作元素数、0x720830 mov edx,[edi+0x18] 作数组基址。R409 对直接绝对寻址 [0xa83d10+disp] 扫描未见 +0x18/+0x24 写点，仅 0x5fa477/0x5fab1c/0x5fb26f 写 +0x10、0x5fa447/0x5fab5b/0x5fb296/0x77b571 写 +0x12、0x68ace9 写 +0x3c。

目标问题（本轮待回答的游戏代码问题）：全局容器对象 0xa83d10 的字段 +0x18（数组基址）与 +0x24（元素数）到底在哪里被写入初始化；+0x3c 处单次写（0x68ace9）与后续大量读的语义是什么。哪项观察能区分候选：如果能找到 lea reg,[0xa83d10] 或 mov reg,0xa83d10（reg 非 ecx）后紧跟 mov [reg+0x18]/[reg+0x24]，或找到对绝对地址 0xa83d28/0xa83d34 的写指令，则字段确在静态代码中初始化；如果所有引用都只是 mov ecx,0xa83d10 且全 .text 无任何 +0x18/+0x24 写，则字段由运行期或 heapsort 之外的构造路径填充（静态不可见）。

候选解释（用观察区分，禁止猜符号名）：
- H1：+0x18/+0x24 通过寄存器基址写初始化（lea/mov 把 0xa83d10 装入某寄存器后 mov [reg+disp]），或对绝对地址 0xa83d28/0xa83d34 直接写。证据应为存在至少一条这样的写指令并给出地址+字节。
- H2：+0x18/+0x24 在静态代码中从未写，只被读（BSS 初值 0，运行期由外部/构造填充）。证据应为全 .text 无任何写指令命中这两个偏移，且引用全是 mov ecx,0xa83d10 或读。
- H3：+0x18/+0x24 由一次 rep stosd/memset 批量初始化（edi=0xa83d10）。证据应为 mov edi,0xa83d10 后跟 rep stosd 或 call memset 且 this=0xa83d10。
- H4：证据不足，无法区分。

关键区分观察（用一条 python3 命令输出全部）：pefile 打开 ra2bench/gamemd.exe 取 imagebase 与 .text 节范围；capstone disasm_lite 分块流式扫描 .text，找出所有字节序列含 10 3d a8 00（0xa83d10 的 disp32/immediate）的指令并分类（mov ecx 立即数 / lea reg / mov 其他 reg 立即数 / 内存操作数），记录地址+字节+助记符。单独统计：lea reg,[0xa83d10]（8d ?? 10 3d a8 00）条数；mov reg,0xa83d10（b8..bf + 10 3d a8 00）按寄存器分组条数；对绝对地址 0xa83d28(+0x18)/0xa83d34(+0x24)/0xa83d4c(+0x3c) 的读与写分别计数（写模式 89 15/89 1d/.. 与 c7 05；读模式 a1/8b 0d/8b 15/..）。对每条 lea/mov-imm 命中，在其后 32 字节窗口内查找 mov [reg+0x18]/[reg+0x24] 写。对 +0x3c：列出 0x68ace9 写点前后各 8 条指令，并统计全 .text 引用 0xa83d4c 的指令条数与读写方向。正反控：正控字节锚点 10 3d a8 00 命中数应等于 mov ecx 114 加其它形式；反控 11 3d a8 00（0xa83d11）命中应为 0。输出 exe sha256 与 .text sha256。

一次取证纪律：用一条 python3 命令完成上述全部（节表+扫描+分类+读写统计+正反控+sha256 同一命令）。脚本保存同目录。

产物目录：/home/t628/projects/ra2-campaign-forge/_r410/carda/
输出文件：evidence.json、facts.md、commands.log、脚本（如 trace_fields.py）。

必须交付：H1/H2/H3/H4 之一，给出最关键证据（地址+字节+指令+统计+sha256），列已排除解释与仍缺证据。数字实测，禁止预估。请求约 80 轮，取得可复算结果即交付。
