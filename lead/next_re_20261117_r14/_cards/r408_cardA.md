# Card A · R408 · 0x7207f0 this(ecx) 来源与 [edi+0x18]/[edi+0x24] 对象归属静态取证

你是 t628 本机 R17 静态逆向执行员。只读反汇编与交叉引用，禁止启动 gamemd.exe；禁止元审计追查 harness/re-tool/re_guardian 源码或历史轮次取消原因。所有数字先实测再填，禁止预估。严格遵守防 OOM：绝不对整段 .text 开 detail=True 一次性 disasm；全段线性只用 disasm_lite 或 <=64KB 分块流式；仅命中地址单独开 detail=True。

背景（已由 R406/R407 实证，需你独立复算而非照抄）：0x7207ff mov edi,ecx 是 0x7207f0 函数内唯一写 edi；0x720821 mov eax,[edi+0x24] 作元素数，0x720830 mov edx,[edi+0x18] 作数组基址；0x720824 xor ebx,ebx 起下标循环，0x720833 lea esi,[ebx*4]，0x720925 inc ebx，0x720926 cmp ebx,eax，0x720928 jl 回 0x720830；循环内 0x7208ec fstp [edx+0x284]。R406 裁定 0x7208e1 [ebp] 是二级指针容器非 vtable 对象。

目标问题：这个 edi=ecx 的 this 对象来自哪个上层调用者？是否有虚调用 call [eax+imm] 以该对象为 this？0x7207f0 自身的调用点有哪些，进入时 ecx 由谁装载？

候选解释（用观察区分，禁止猜符号名）：
- H1：0x7207f0 是被虚表槽间接调用的方法，ecx 由调用方从某个对象的 [this+slot] 取出的子对象地址；证据应为 E8/FF15 交叉引用里出现对 0x7207f0 的取址（保存进 .rdata 虚表）或 call 0x7207f0 前 mov ecx,reg 且 reg 来自 [something]。
- H2：0x7207f0 由 0x407b61 音频加载链内部直接 call，ecx 是 0x407c63 存入 [esi+0x9c] 的 WAVEFORMATEX* 或其容器；证据应为 0x407b61 窗口内出现 call 0x7207f0 或 lea/取址，且 ecx 装载与 [esi+0x9c] 或 0x408610 返回值相关。
- H3：0x7207f0 只被一处普通 call，ecx 来自全局固定地址（mov ecx,ds:[0x_addr]）；证据应为调用点直接读全局。
- H4：证据不足，无法区分。

能区分的关键观察：全 .text 对 0x7207f0 的 E8 直接 call 次数与地址、对 0x7207f0 取址放进虚表/数据表的 FF15/8b/lea 引用、每个直接调用点前 40 字节内 ecx 的写入来源，以及这些调用点是否位于 0x407b61/0x408610 窗口内。

产物目录：/home/t628/projects/ra2-campaign-forge/_r408/carda/
输出文件：evidence.json、facts.md、commands.log，脚本同目录（如 trace_7207f0.py）。

一次取证纪律：用一条 python3 命令输出全部证据。建议：用 pefile 取 .text VA/file offset 与 imagebase；capstone disasm_lite 全段线性扫描统计 E8 rel32 目标==0x7207f0 的直接 call 地址（对每条命中再开 detail 反汇编上下文 40 字节）；对 .rdata 扫描 4 字节小端值==0x7207f0 的取址位置；对每个直接调用点向上回溯 40 字节列所有 mov ecx,... 指令（detail=True 仅对这些小窗口）；符号表 out/reverse/symbols.json 查 0x7207f0 附近命名（若查不到如实写 0 命中，禁止编造名字）。正反控：正控为 0x7207f0 首字节序列应含 0x7207ff 的 8b f9（mov edi,ecx）；反控为扫描一个明显错误目标（如 0x7207f1 非函数入口）E8 命中应与 0x7207f0 不同。

必须交付：H1/H2/H3/H4 之一，给出最关键证据（地址+字节+交叉引用数+sha256），列已排除解释与仍缺证据。数字实测，禁止预估。请求约 80 轮，取得可复算结果即交付。
