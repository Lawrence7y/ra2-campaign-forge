# Card A · R411 · R406–R410 五组静态结论入 FACT_INDEX 机械核验与 V659 升版

你是 t628 本机 R17 静态逆向执行员。只读反汇编、字节核验与台账机械比对，禁止启动 gamemd.exe；禁止元审计追查 harness/server.py/re_guardian.py/re-tool 源码或历史轮次取消原因。所有数字先实测再填，禁止预估。严格遵守防 OOM：绝不对整段 .text 开 detail=True 一次性 disasm；全段线性只用 disasm_lite 或 <=64KB 分块流式并释放；仅命中地址单独开 detail=True。

背景：R406–R410 已产出五组可复算静态结论，但尚未按新事实项或既有项补强流程进 FACT_INDEX：
1) 0xa83d10 落 .data BSS（delta 0x271d10 > raw 0x6c000，初值零），字节签名 b9 10 3d a8 00（mov ecx,0xa83d10）命中 114；字段 +4/+8 各 7 读、+0x10/+0x12 多处写、+0x3c 4 处写 198 读；+0x18/+0x24 静态无写只被读。
2) 0x408610 输出 +0x14 三写：0x408798/0x4087b6/0x4087c3，tag=0x11 路径 (2*nChannels*nSamplesPerSec)>>2、tag=1 路径 (wBitsPerSample/8)*nChannels*nSamplesPerSec。
3) 0x7207f0 三处直接 E8 call（0x4795cd/0x52c934/0x530d00），前最后 ecx 写均为 mov ecx,0xa83d10；函数内 mov eax,[edi+0x24] 元素数、mov edx,[edi+0x18] 数组基址。
4) +0x18/+0x24 静态无写：绝对写 0、lea/mov 非 ecx 加载 0、rep stosd 0；引用模式为 114×mov ecx 加成员调用。
5) 0x408560 唯一直接调用点 0x7208ce，分子 RIFF data 字节数，分母 [ecx+0x14] 同源 0x408610，结果毫秒写入上层对象 +0x284 浮点。

目标问题：上述五组数字能否逐条在现有二进制上复算，并以最小、可机械核验的方式落入 FACT_INDEX 新版本目录，同时保持指针与门禁一致。区分观察：若任一关键数字（114、三处 call、三处 +0x14 写、+0x18/+0x24 绝对写 0、唯一 0x408560 调用点）与卡片不符，则禁止按原口径落账，必须先登记差异；若全部一致，则生成 V659 目录与证据摘要供主会话写指针。

候选解释：
- H1：五组结论全部可复算，按既有项补强写入一条新事实项或既有 F01/F58/F60 补强即可。
- H2：部分数字因口径（disasm_lite 失同步、函数边界、字节锚点）不一致，需订正后才能落账。
- H3：现有 FACT_INDEX 已包含等价事实，无需新版本，只需登记指针核查。
- H4：证据不足。

关键区分观察（一条 python3 命令完成全部）：pefile 打开 ra2bench/gamemd.exe 得 imagebase/节表/sha256；对 .text 用 <=64KB 分块 disasm_lite 或字节锚点重同步扫描，统计 b9 10 3d a8 00 命中数与反控 11 3d a8 00 命中数；对 0x7207f0..0x720900 小窗口 detail=True 列三处 E8 目标与 ecx 装载；对 0x408610..0x4087df 小窗口 detail=True 列三处 894314 写和 imul/sar 链；对 +0x18/+0x24 绝对地址 0xa83d28/0xa83d34 统计读/写；字节扫描 E8 rel32 统计直接 call 0x408560 的点；从项目根读取 FACT_INDEX_CURRENT.md 指针路径与 sha256/字节数/行数，读取指针所指 FACT_INDEX.tsv 校验；读取 R410 两份 evidence.json 的 sha256 作为证据路径；比较指针版本 V657 与同目录最大版本 V658，指出是否已有 V658 未指针化；输出所有实测值到 evidence.json。正反控：正控 b9 10 3d a8 00 命中 114；反控 11 3d a8 00 命中 0；指针文件 sha256 与实测一致；错位 1 字节反汇编明显不同。

产物目录：/home/t628/projects/ra2-campaign-forge/_r411/carda/
输出文件：evidence.json、facts.md、commands.log、脚本（如 verify_for_factindex.py）。
禁止直接修改 FACT_INDEX_CURRENT.md 或任何 R14_COMMON/LEAD_LOCK/LEDGER/STATUS_BOARD/BOARD_ARCHIVE 文件；只提出可复算的证据摘要与建议新事实文本，由主会话按写入纪律落盘。请求约 80 轮，取得可复算结果即交付。
