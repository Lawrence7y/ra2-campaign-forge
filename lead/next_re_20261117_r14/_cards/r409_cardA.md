# Card A · R409 · 0xa83d10 全局对象节归属与初始化写入点静态取证

你是 t628 本机 R17 静态逆向执行员。只读反汇编与交叉引用，禁止启动 gamemd.exe；禁止元审计追查 harness/re-tool/re_guardian 源码或历史轮次取消原因。所有数字先实测再填，禁止预估。严格遵守防 OOM：绝不对整段 .text 开 detail=True 一次性 disasm；全段线性只用 disasm_lite 或 <=64KB 分块流式并释放；仅命中地址单独开 detail=True。

背景（R408 已实证，需你独立复算而非照抄）：0x7207f0 入口后 0x7207ff mov edi,ecx；函数内恰 3 处直接 E8 call（0x4795cd/0x52c934/0x530d00），每处前最后一条 ecx 写均为 mov ecx,0xa83d10。0xa83d10 在二进制中被引用 114 次，指向 0x7207f0 的数据引用命中 0，vfunc 命中 0。0x7207f0 内 0x720821 mov eax,[edi+0x24] 作元素数、0x720830 mov edx,[edi+0x18] 作数组基址。

目标问题：0xa83d10 这个全局位于哪个 PE 节（.data/.bss/.rdata 或其他），它的 4 字节初始值是什么；在上述 114 处引用中，哪些是写入（初始化该全局或写其字段），是否存在把 0x7207f0 地址或数组地址写进该全局/其字段的指令；该全局是否可能是 0x7207f0 方法所操作的容器对象本体。

候选解释（用观察区分，禁止猜符号名）：
- H1：0xa83d10 是 .data/.bss 中的全局容器对象本体，mov ecx,0xa83d10 直接把对象地址作 this；证据应为节归属为可写数据节、该地址处 4 字节初值或 BSS 零填充、且存在写 [0xa83d10+0x18]/[0xa83d10+0x24] 的指令。
- H2：0xa83d10 是指针槽（保存别处对象地址），ecx 取的是槽值而非对象地址；证据应为 mov ecx,ds:[0xa83d10] 或该地址处 4 字节初值是可指向 .text/.data 的非零 VA，且存在对 [0xa83d10] 的写入。
- H3：0xa83d10 是只读表项或代码区常量，仅作标记/偏移；证据应为节归属 .rdata/.text、初值非 VA、且无写指令。
- H4：证据不足，无法区分。

关键区分观察：pefile 节表给出 0xa83d10 的节名、节 VA 范围、文件中的初值（若在 BSS 则明确写零填充）；全 .text 用 disasm_lite 扫描所有引用 0xa83d10 的指令（直接立即数、disp32 内存操作数），统计条数并列出读写方向；对命中窗口单独 detail=True 反汇编，找出所有 mov [0xa83d10+disp],reg 或 mov [0xa83d10],reg 写点；反控扫描一个明显错误的相邻地址（如 0xa83d11），引用数应显著不同。

产物目录：/home/t628/projects/ra2-campaign-forge/_r409/carda/
输出文件：evidence.json、facts.md、commands.log，脚本同目录（如 trace_a83d10.py）。

一次取证纪律：用一条 python3 命令输出全部证据（节表归属+初值+引用清单+读写统计+正反控+sha256 同一命令完成）。建议：pefile 打开 ra2bench/gamemd.exe 取 imagebase 与节表；capstone disasm_lite 全段线性扫描，用正则/操作数文本匹配含 a83d10 的指令，记录地址与助记符；对命中地址上下各 8 条开 detail=True；init 值直接从文件偏移读 4 字节；symbol 表 out/reverse/symbols.json 查 0xa83d10 附近命名，0 命中就如实写。

必须交付：H1/H2/H3/H4 之一，给出最关键证据（地址+字节+节归属+引用统计+sha256），列已排除解释与仍缺证据。数字实测，禁止预估。请求约 80 轮，取得可复算结果即交付。
