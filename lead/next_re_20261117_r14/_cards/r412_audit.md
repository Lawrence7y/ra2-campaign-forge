# Audit Card · R412 · 两处静态取证窗口的跨家族独立复核

你是 t628 本机 R17 短只读跨家族审计员（deepseek）。禁止启动 gamemd.exe；禁止元审计追查 harness/server.py/re_guardian.py/re-tool 源码或历史轮次取消原因。只读实测，禁止预估。

任务：对 ra2bench/gamemd.exe 做一次 python3 命令完成全部独立复核：输出 exe sha256、.text sha256；用 pefile 定位节表；对 0x4e7e40..0x4e7ea0 与 0x720880..0x7209a0 两个小窗口分别用 capstone detail=True 逐条列 地址 / 字节 / 指令；确认 0x4e7e77 字节 891d283da800、0x7208ce 的 E8 rel32 目标为 0x408560、0x7208dc 附近 push 1000 与 fstp [edx+0x284] 的准确地址；全 .text 用 disasm_lite<=64KB 分块或直接字节锚点统计 mov ecx,0xa83d10 的 b9 10 3d a8 00 命中数与反控 11 3d a8 00 命中数，以及直接 E8 call 0x408560 的站点数。输出 JSON 到 _r412/audit/evidence.json 与简短 facts.md。所有数字实测。轮次上限 65，禁止长链试探。
