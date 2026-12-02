# R212 跨家族只读审计卡 B（deepseek）：CRT 启动/退出序与 locale 族独立复算

工作目录：/home/t628/projects/ra2-campaign-forge
二进制：ra2bench/gamemd.exe（sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，4825360 B）
助手模块：sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0') 后 import pe_x as X；提供 RAW / r2o(va) / sec_of(va) / B（段表 dict，键 .text/.rdata/.data/.rsrc/.detour，每项含 lo/hi_file/hi_virt/va/vsize/rawptr/rawsize）/ iatn(va) / md_d / md_l / cstr_at(va,n)。
被测脚本：_r212/s2_FINAL.py（输出 _r212/s2_FINAL.out，94 断言 0 FAIL）。

## 纪律
1. 只读，不得修改被测脚本与任何四件套文件；自用脚本只写 _r212/auditb_*.py。
2. 自己写脚本独立复算，不得复制 s2_FINAL.py 的实现，也不得只读它的输出了事。
3. 一次性把下面 12 条全部算完再回复，禁止逐条命令磨预算。
4. 禁止对整段 .text 开 detail=True 一次性 disasm（OOM 红线）；线性扫描用 md_l.disasm_lite 按 64KB 分块。
5. 与我方陈述不一致处直接写你的数字，不要迁就。

## 12 条待复算
C1 0x87c958 起 0x30 步长 5 项：每项第 0 个 dword 是否 [932,936,949,950,1361]；0x87c958+5*0x30 是否 == 0x87ca48；0x87ca48 处首 dword 是否为 0x00090020。
C2 0x87c950 4 字节是否 01 02 04 08；0x87c954 是否为 0。
C3 五项各 0x10 偏移处的 8 字节区间：是否仅第 0 项为 a6 df 其余全零。
C4 函数 0x7d3482（CFG：从入口展开，jcc 目标在体内续解，ret 与"目标不在体内"的 jmp 终止；上限 80000 条）体字节数、指令条数、ret 数，是否 429 / 143 / 1。
C5 函数 0x7d3679 体字节数、条数、ret 数（是否 51 / 19 / 5），以及四对常量映射：0x7d36a6 返回 0x411、0x7d36a0 返回 0x804、0x7d369a 返回 0x412、0x7d3694 返回 0x404。
C6 函数 0x7d362f 体字节数/条数/ret（是否 74 / 15 / 1），是否 cmp eax,-2/-3/-4 三分支且 -3 分支 jmp dword [0x7e12d8]、-2 分支 jmp dword [0x7e12dc]；这两个 IAT 槽的 iatn 是否分别是 GetACP / GetOEMCP。
C7 函数 0x7d5ac0 体字节数/条数/ret（是否 185 / 71 / 1），其 E8 直接调用者是否恰 0x7cd8af。
C8 函数 0x7d5b79 体字节数/条数/ret（是否 153 / 62 / 1），调用者是否恰 0x7cd8aa。
C9 函数 0x7dabac 体字节数/条数/ret（是否 103 / 49 / 2），体内是否同时 call 0x7c9430 与 call 0x7d5408 且含 0x7dabe8 这条 call 0x7cd917。
C10 函数 0x7cbe1c 体字节数/条数/ret（是否 165 / 53 / 2），其 E8 调用者是否恰 {0x7cbde4,0x7cbdf5,0x7cbe04,0x7cbe13}，体内 call 0x7cbed3 是否恰 2 次。
C11 四张 .data 指针表的槽数与零元素数：[0x812000,0x815da4)=3945/1、[0x815da8,0x815dbc)=5/1、[0x815dc0,0x815dd0)=4/1、[0x815dd4,0x815ddc)=2/1；第二张是否恰为 [0,0x7c979c,0x7cb33d,0x7d386a,0x7d9fac]；第一张非零值是否全落 [0x401000,0x7e038d)。
C12 WinMain 0x6bb9a0 的 CFG：指令条数是否 3773、指令字节和是否 13069、最远可达指令末是否 0x7b8724、是否覆盖 0x6be0cb 与 0x6be14e。
C13 0x6be0cb 是否零 E8 站点、零 dword 立即数引用；其紧前 5 字节是否 e8 75 8c d4 ff（call 0x406d40）；反控：0x6be1c0 是否恰 1 处 dword 立即数引用。
C14 CRT 错误码表 0x87cba8 起 18 项步长 8 是否 [2,8,9,10,16,17,18,19,24,25,26,27,28,120,121,122,252,255]，且 9 号指向的字符串是否以 R6009 开头并含 environment。

## 交付
写 _r212/audit_deepseek_r212_b.json（14 条，每条给 true/false + 你算出的数字）并在回复里列表。
