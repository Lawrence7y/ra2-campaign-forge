# Card B · R410 · 0x408610 输出结构 +0x14 槽上层消费者字节率/帧率语义静态取证

你是 t628 本机 R17 静态逆向执行员。只读反汇编与交叉引用，禁止启动 gamemd.exe；禁止元审计追查 harness/re-tool/re_guardian 源码或历史轮次取消原因。所有数字先实测再填，禁止预估。严格遵守防 OOM：绝不对整段 .text 开 detail=True 一次性 disasm；全段线性只用 disasm_lite 或 <=64KB 分块流式并释放；仅命中地址单独开 detail=True。

背景（R404/R405/R406/R409 已实证，需你独立复算而非照抄）：0x408610 是 RIFF/WAVE 解析函数（ecx=IStream*、edx=WAVE 头、栈传 BYTE** 输出），其输出结构偏移 +0x14 被三次写：0x408798 mov [ebx+0x14],eax（eax=dword[esi+8]=nAvgBytesPerSec）、0x4087b6 mov [ebx+0x14],eax（imul 积）、0x4087c3 mov [ebx+0x14],eax（条件 sar eax,2 后）。R404 实证 0x408560 计算 edx:eax = dword[edx]*1000 / dword[ecx+0x14]（64 位除法辅助 0x7c9380）。R405 实证 [ecx+0x14] 由 0x408610 内写。R409 实证最终 +0x14 = tag=0x11 路径 (2*nChannels*nSamplesPerSec)>>2；tag=1 路径 (wBitsPerSample/8)*nChannels*nSamplesPerSec。

目标问题（本轮待回答的游戏代码问题）：0x408610 输出结构 +0x14 槽存的是字节率（bytes/sec）还是帧率（frames/sec），其上层消费者如何使用它。哪项观察能区分：若 0x408560 的分子 [edx] 是字节计数（文件已读字节/采样字节），除数为字节率，则商是毫秒（H1 字节率）；若分子是帧计数、除数为帧率，则商是毫秒但语义为帧（H2 帧率）；若 [ecx+0x14] 并非来自 0x408610 的 ebx+0x14，则上述关联不成立（H3）。

候选解释（用观察区分，禁止猜符号名）：
- H1：+0x14 是字节率 bytes/sec，0x408560 分子 dword[edx] 是字节位置/字节数，商=毫秒；证据应为 0x408560 调用点的 edx 指向一个按字节累加的计数，且 ecx+0x14 与 0x408610 写入值同源。
- H2：+0x14 是帧率 frames/sec，分子是帧计数；证据应为分子来自帧索引/[esi+某偏移] 的帧推进，且 imul 积去除了 bytes/sample 因子。
- H3：ecx+0x14 与 0x408610 的 ebx+0x14 不同源，或 0x408560 另有除法语义；证据应为调用点 ecx 指针来自与 0x408610 输出无关的对象。
- H4：证据不足，无法区分。

关键区分观察（用一条 python3 命令输出全部）：pefile 打开 exe 取节表；在 0x408540..0x4085b0 小窗口 detail=True 线性反汇编 0x408560 全部指令（含字节），确认 edx:eax = [edx]*1000/[ecx+0x14] 及 0x7c9380 调用；全 .text 用 disasm_lite 或字节扫描 E8 rel32 找所有直接 call 0x408560 的点，列出地址+前 6 条指令；对 0x7208ce 调用点，detail 反汇编 0x7208b0..0x7208f0，追踪 edx 与 ecx 的来源（edx 是否来自 0x7208e1 mov edx,[ebp] 二级指针容器；ecx 是否由 0x408610 输出结构指针传递），判断 ecx+0x14 与 0x408610 ebx+0x14 是否同一对象；在 0x408610 输出结构写后，追 0x407c63 mov [esi+0x9c],edx 存储点是否被后续 0x408560 调用路径读取（列出 [esi+0x9c] 的读点）。正反控：正控 0x408560 入口字节应为确定序列，反控错误地址错位反汇编应明显不同。输出 exe sha256 与两个窗口 sha256/字节数。

一次取证纪律：用一条 python3 命令完成上述全部（节表+0x408560 窗口反汇编+调用点扫描+0x7208 调用点追踪+[esi+0x9c] 读点+正反控+sha256 同一命令）。小窗口可直接 detail=True（允许），全段只用 disasm_lite。符号表 out/reverse/symbols.json 查 0x408560/0x7208ce 附近命名，0 命中如实写。

产物目录：/home/t628/projects/ra2-campaign-forge/_r410/cardb/
输出文件：evidence.json、facts.md、commands.log、脚本（如 trace_consumer.py）。

必须交付：H1/H2/H3/H4 之一，给出最关键证据（地址+字节+逐条指令+调用点+sha256），列已排除解释与仍缺证据。数字实测，禁止预估。请求约 80 轮，取得可复算结果即交付。
