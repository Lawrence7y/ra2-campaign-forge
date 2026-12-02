# R212 跨家族只读审计卡（deepseek）：CRT locale/exit 族证据独立复算

工作目录：/home/t628/projects/ra2-campaign-forge
二进制：ra2bench/gamemd.exe（sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，4825360 字节）
助手模块：sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r211/s0') 后 import pe_x as X；提供 RAW / r2o(va) / sec_of(va) / B（段表 dict，键为 .text/.rdata/.data/.rsrc/.detour，每项含 lo/hi_file/hi_virt/va/vsize/rawptr/rawsize） / iatn(va) / md_d / md_l / cstr_at(va,n)。
被测脚本：_r212/s1_FINAL.py（输出 _r212/s1_FINAL.out，73 断言 0 FAIL）。

## 纪律
1. 只读，不得修改任何文件；不得写入 _r212 以外的路径。
2. 自己写脚本独立复算，不得直接采信 s1_FINAL.py 的实现（尤其不要复制它的辅助函数），也不得只看它的输出了事。
3. 一次性把 12 条全部复算完，输出 TRUE/FALSE + 你算出的数字。禁止逐条命令试探。
4. 禁止对整段 .text 开 detail=True 一次性 disasm（OOM 红线）；线性扫描用 md_l.disasm_lite 按 64KB 分块。
5. 结论中如有与我方陈述不一致处，直接写明你的数字，不要迁就。

## 12 条待复算
C1 0x87c958 起按 0x30 步长 5 项的每项第 0 个 dword 是否为 [0x3a4,0x3a8,0x3b5,0x3b6,0x551]，且 0x87c958+5*0x30 是否恰等于 0x87ca48。
C2 0x87c950 起 4 字节是否 01 02 04 08，0x87c954 是否为 0。
C3 函数 0x7d3482 的 CFG（从入口展开，遇 ret 与尾部 jmp 停）体字节数与指令条数，是否为 429 与 143，ret 数是否为 1。
C4 0x7d3482 体内是否恰有 3 条 movsd、是否恰 2 次 call 0x7d3679、是否恰 1 次间接 call dword [0x7e12d4]。
C5 0x7d3679 体字节数、指令条数，以及"比较常量 -> 返回值"四对：返回 0x411 / 0x804 / 0x412 / 0x404 各自对应的入参常量（提示：用 sub 链，不是 cmp 链）。
C6 全 .text 线性 disasm_lite（64KB 分块）总解码条数，以及 call 目标等于 0x7d3482 / 0x7d386a / 0x7d36ac / 0x7d36d5 / 0x7d3679 / 0x7d5f31 / 0x7cd917 / 0x6be0cb / 0x7d9fac 的站点数。
C7 表 0x87cba8 起 18 项步长 8 的错误码序列是否为 [2,8,9,10,16,17,18,19,24,25,26,27,28,120,121,122,252,255]，上界 0x87cc38-0x87cba8 是否等于 18*8。
C8 函数 0x7d5f31 体字节数与指令条数（是否 339 / 100），体内是否出现常量 0x87cba8 与 0x87cc38。
C9 函数 0x7cd917 体字节数与条数（是否 37 / 10），其第 3 个 call 是否为间接 call dword [0x87c2a0]，且 0x87c2a0 处 dword 是否为 0x7cbded。
C10 amsg_exit 0x7cd917 的 10 个站点里，紧前一条指令为 push 9 的站点是否恰 3 个，地址是否为 0x7d5b0e / 0x7d5b3d / 0x7dabe8（用对齐链反解，不要用固定宽度切片）。
C11 .data 内 _initterm 的两张表：第一张 [0x812000,0x815da4) 槽数是否 3945 且首槽为 0、非零槽是否 3944、全部非零值是否落在 .text 虚拟范围 [0x401000,0x7e038d)；第二张 [0x815da8,0x815dbc) 5 槽是否为 [0,0x7c979c,0x7cb33d,0x7d386a,0x7d9fac]。
C12 _initterm 调用点 0x7cbdd3 附近：两次 call 0x7cbed3 的四个 push 立即数按出现顺序是否 [0x815dbc,0x815da8,0x815da4,0x812000]。
C13 WinMain 0x6bb9a0 的 CFG 是否覆盖 0x6be0cb、0x6be14e、0x6be15b；CFG 体末端落在何处。
C14 0x6be0cb 是否存在 E8 直接调用者、是否存在 dword 立即数引用（全文件 4 字节对齐与非对齐都要查）。

## 交付
在 _r212/audit_deepseek_r212.json 写 {"items":[{"id":"C1","true":true/false,"mine":"...","theirs":"..."}...],"notes":"..."} 形式结论，并在回复里列出 14 条 TRUE/FALSE 与关键数字。
