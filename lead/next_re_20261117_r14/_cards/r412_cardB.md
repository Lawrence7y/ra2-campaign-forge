# Card B · R412 · 0x408560 毫秒结果 [edx+0x284] 上层消费者与 0x7208dc 二次除 1000 用途

你是 t628 本机 R17 静态逆向执行员。只读反汇编与交叉引用，禁止启动 gamemd.exe；禁止元审计追查 harness/server.py/re_guardian.py/re-tool 源码或历史轮次取消原因。所有数字先实测再填，禁止预估。严格遵守防 OOM：绝不对整段 .text 开 detail=True 一次性 disasm；全段线性只用 disasm_lite 或 <=64KB 分块流式并释放；仅命中地址单独开 detail=True。

背景：R410/R411 已实证 0x408610 输出 +0x14 是 bytes/sec，0x408560 是唯一直接调用点 0x7208ce，以 RIFF data 字节数为分子、[ecx+0x14] 为分母得到毫秒。R411 截获 0x7208b0 后关键字节：...e89f8a0a00 (call 0x408560) 8b5500 (mov edx,[ebp]) 89442414 (mov [esp+0x14],eax) db442414 (fild dword [esp+0x14]) d99a84020000 (fstp dword [edx+0x284]) 8d8c2490000000 c7442438b0167e... 另有 6a0068e8030000 52 50（push 1000 与 RIFF data 字节数），指向 0x7208dc 附近还有一次除 1000。

目标问题：0x408560 返回的毫秒整数写为浮点 [edx+0x284] 后，该字段的上层消费者是谁；0x7208dc 附近第二次除 1000 作用于哪个量；能否从静态证据确定这是音频播放进度或时间戳字段。区分观察：若能在 0x7208xx 函数尾部或调用者中找到 [reg+0x284] 的读且与 UI/计时/混音调用链相邻，即可定名；若全 .text 中 +0x284 读只出现在另一个明确对象类型上，则须区分对象身份；若第二次除 1000 是独立路径，须给出分子分母来源。

候选解释：
- H1：[edx+0x284] 是播放进度毫秒浮点，上层消费者是 UI 刷新或音频回调；第二次除 1000 是独立二级换算。
- H2：[edx+0x284] 仅在本函数写入，无上层静态可读消费者，语义不可定名。
- H3：[edx+0x284] 属于不同对象类型，与 0x408560 结果无关，R410 链误判。
- H4：证据不足。

关键区分观察（一条 python3 命令完成全部）：pefile+capstone，exe sha256/.text sha256 一次输出；对 0x720880..0x7209a0 小窗口 detail=True 逐条列地址/字节/指令，标注 call 0x408560、fild/fstp [edx+0x284]、所有 push 1000 与 div/idiv 相关指令；从 0x7208xx 函数首向后回溯 edx/ebp 来源，确定写目标对象的类型线索（相邻 vptr 装载、lea/构造调用）；全 .text 用 disasm_lite<=64KB 分块扫描含 disp 0x284 的 [reg+0x284] 读写指令（4 字节 disp32 模式 8b 82/89 82 等及 fld/fstp 模式），统计读写次数和地址列表，区分本函数写作与非本函数读取；对 0x7208dc 附近窗口 detail=True 定位二次除 1000 的实际指令字节与操作数；输出 exe/.text/窗口 sha256 与全部实测数字。正反控：0x7208ce 处字节必须以 e8 开头且 rel32 目标=0x408560；0x7208ce+1 错位反汇编必须明显不同；全 .text 扫 0x408560 直接 call 恰 1 处。输出 evidence.json、facts.md、commands.log。

产物目录：/home/t628/projects/ra2-campaign-forge/_r412/cardb/
输出文件：evidence.json、facts.md、commands.log、脚本（如 progress_field_probe.py）。
必须交付 H1/H2/H3/H4 之一，给出最关键证据（地址+字节+指令+频次+sha256），列已排除解释与仍缺证据。请求 80 轮，取得可复算结果即交付。
