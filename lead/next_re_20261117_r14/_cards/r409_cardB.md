# Card B · R409 · 0x408610 fmt 分支尺寸计算与 [ebx+0x14] 写入语义静态取证

你是 t628 本机 R17 静态逆向执行员。只读反汇编与交叉引用，禁止启动 gamemd.exe；禁止元审计追查 harness/re-tool/re_guardian 源码或历史轮次取消原因。所有数字先实测再填，禁止预估。严格遵守防 OOM：绝不对整段 .text 开 detail=True 一次性 disasm；全段线性只用 disasm_lite 或 <=64KB 分块流式并释放；仅命中地址单独开 detail=True。

背景（R406/R407/R408 已实证，需你独立复算而非照抄）：0x408610 读取 18 字节 WAVEFORMATEX 到 [esp+0x1c]，校验 'RIFF'(0x46464952)、'WAVE'(0x45564157) 与 size==0xc。fmt 分支两写互斥：0x40876a mov dword [ebx+0x10],2（tag=0x11 路径），0x408789 mov [ebx+0x10],cx（cx=word[esi+0xe]>>3，tag=1 路径），0x408758 jne 分流、0x408771 jmp 汇合；[ebx+4] 是标记常量 1(0x408760)/0(0x40877b)，0x4087b0 mov ecx,[ebx+4] 决定 sar eax,2 是否执行。0x4087b6 imul eax 涉及 [ebx+0x10]、[esi+2]、[esi+4]。

目标问题：0x4087b6 imul 链的三个因子及 0x4087c3 写 [ebx+0x14] 的最终尺寸语义是什么；这条计算在 tag=0x11 与 tag=1 两条互斥路径上分别产生什么表达式；sar eax,2 的条件究竟由 [ebx+4] 的哪个取值触发。

候选解释（用观察区分，禁止猜符号名）：
- H1：[ebx+0x14] = word[ebx+0x10] * word[esi+2] * word[esi+4] / 4（当 [ebx+4]==某值），是 4 字节对齐后的采样数据字节数或帧数；证据应为 imul 两操作数是 16 位或 32 位寄存器来自 [esi+2]/[esi+4]，sar 前 cmp ecx 值与 0x408760/0x40877b 写入值对应。
- H2：[ebx+0x14] 是位深/块对齐参数，imul 三因子中 [esi+2]/[esi+4] 语义为 channels 与 sample rate 之外的字段；证据应为 [esi+2]/[esi+4] 来自 18 字节缓冲中明确偏移，且结合 fmt tag 分支推断。
- H3：sar eax,2 恒不执行或恒执行，[ebx+4] 不是条件源；证据应为 0x4087b0 写 ecx 后无依赖或 cmp 恒定。
- H4：证据不足，无法区分。

关键区分观察：从 0x408610 到 0x4087df 窗口内对 [ebx+0x10]、[ebx+0x14]、[esi+2]、[esi+4]、[ebx+4] 的全部读写指令按地址列出，给出 0x4087a0..0x4087d0 区间逐条反汇编（含字节），确定 imul 操作数宽度与来源、sar 前的 cmp/jcc 目标与 [ebx+4] 两写点的常量值；统计 0x4087c3 写 [ebx+0x14] 在窗口内出现次数；正反控：正控为 0x4087b6 首字节应含 imul 操作码（0x0f af 或 69/6b）；反控为错误地址 0x4087b7 反汇编对齐应明显不同。

产物目录：/home/t628/projects/ra2-campaign-forge/_r409/cardb/
输出文件：evidence.json、facts.md、commands.log，脚本同目录（如 trace_4087c3.py）。

一次取证纪律：用一条 python3 命令输出全部证据（pefile 节映射+0x408610..0x4087df 反汇编+关键指令统计+正反控+sha256 同一命令完成）。对 0x408610..0x4087df 这约 464 字节的小窗口可直接 detail=True 线性反汇编（这是允许的小窗口，不是整段 .text）；符号表 out/reverse/symbols.json 查 0x408610 附近命名，0 命中就如实写。

必须交付：H1/H2/H3/H4 之一，给出最关键证据（地址+字节+逐条指令+读写统计+sha256），列已排除解释与仍缺证据。数字实测，禁止预估。请求约 80 轮，取得可复算结果即交付。
