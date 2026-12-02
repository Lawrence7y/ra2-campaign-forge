# 卡 R278-B —— xwis.dll 侧 .detour 消费链是否同样挂在 DllMain 上，以及 ra2bench 内是否存在非空条目数组的记录

只读静态取证。项目根 /home/t628/projects/ra2-campaign-forge。
环境 python3 + capstone 5.0.7 + pefile。禁 venv、禁 pip、禁改共享文件，写域仅 _r278/b_ 前缀。禁 git commit。
**最多 80 轮**。一个事实只允许一次脚本运行拿全。不要读主会话脚本，自己写。卡面与产物禁反引号。

## 已确认的底层事实（直接引用，不要重复验证，也不要推翻）
- xyr.dll 与 xwis.dll 都有 .detour 节读取器。xyr.dll 的消费链已静态闭合：PE entry 0x1002aca5 → _DllMainCRTStartup 0x1002acc8 → 0x1002ad35 / 0x1002ad4d 两处 call 0x1000bb90（user DllMain）→ 0x10025fc0 → 0x10025f70 → 0x10025c80（记录解析）→ 0x10025910（按节名 .detour 匹配节表）。
- 记录头布局：dword0 = 头长度（读取器要求 >= 0x40），dword1 = 魔数 0x727444（ASCII Dtr 加 NUL），dword2 = 条目数组起点偏移，dword3 = 条目数组终点偏移；条目首 dword = 条目总长，命中后返回 条目+0x18。
- 两个宿主（gamemd.exe、game.exe）的 dword2 与 dword3 都等于 0x25c0（相等），故条目数组为空，更深一层的记录处理函数在本镜像上不可达。

## 本轮要回答的两个问题
Q1（跨 DLL 对称性）：xwis.dll 里对应的读取器函数（已知在 0x10033ce0 附近，含唯一一处 call 目标 0x10034131）是否能上溯到该 DLL 自己的 DllMain？若能，给出完整静态调用链（每级给地址与字节）；若不能，给出你扫过的所有可能上游与命中数。
Q2（空条目数组是否普遍）：ra2bench 目录下所有 PE（含 dll 与 exe）里，是否存在 dword2 != dword3 的 .detour 记录？若有，给出文件、记录地址、两个值、以及条目数组的内容样本（至少前 3 条条目的首 dword 步长与 +8 处 GUID 首 16 字节）。这决定「记录头更深层的三段拷贝代码」是否在样本集里有任何可执行到它的输入。

## 必须做的取证（一次命令内完成）
1. 枚举 ra2bench 下所有 PE 文件，读出每个文件的节表，报告哪些文件含名为 .detour（或 .detourc / .detourd）的节，给出节 VA / vsize / raw 偏移。同时报告每个此类节起始 0x40 字节的 16 个 dword。
2. 对 xwis.dll：从其 PE entry 开始，按与 xyr.dll 同形的方法上溯到用户 DllMain（判据：函数首部 8b 45 0c / 83 f8 01 类型的 reason 比较，或从 _DllMainCRTStartup 里 call 出来）。报告 0x10033ce0 的调用者集合（用 E8 rel32 字节法，不要只依赖反汇编线性扫描；给出每个命中的调用点地址与前后 8 字节）。反控：目标地址 +1、+0x10、以及一个已知不存在于镜像的地址各扫一次，报命中数。
3. xwis.dll 里两处 cmp dword ptr [reg+4], 0x727444 指令的完整字节，以及所在函数范围。
4. Q2 的判定：对每个含 .detour 的文件，读记录头 16 dword，比较 dword2 与 dword3。如果全部相等，明确写「ra2bench 内非空条目数组记录 0 个」，并给出你扫过的文件清单与每文件的记录地址。如果有不等，给出细节与条目样本。
5. 反控与陷阱检查：ddraw.dll 里有 .detourc / .detourd 节名，但据称其内容不是本协议的记录（魔数 0 次）。请独立核实：报 ddraw.dll 两个节的起始 16 dword 与其中是否出现 0x727444。

## 交付
_r278/b_xwis.txt：
- 节 0 结论段（先写）：Q1 / Q2 各一句结论 + 支撑数字；
- 节 1 PE 枚举与节表；
- 节 2 xwis 调用链（逐级地址 + 字节）；
- 节 3 E8 字节法调用者集合与三个反控；
- 节 4 两处 cmp 字节；
- 节 5 记录头对照表（逐文件 dword2 / dword3）；
- 节 6 ddraw 陷阱核实；
- 节 7 无法判定与仍缺证据。

## 禁止
- 禁对整段 .text 开 detail=True 一次性 disasm 并保留全部对象（会 OOM）。分块 64KB。
- 禁把卡面数字当结论，必须自己算。
- 禁改任何非 _r278/b_ 前缀文件；禁改四件套 / FACT_INDEX / 门禁脚本。
- 禁追查 harness / server.py / re_guardian.py / re-tool 源码，禁做元审计。
