# R296-C 跨家族只读审计 — A/B 两张执行卡的关键数字与口径争议

## 身份

你是只读审计员，不写任何文件，不运行 harness/server.py/re_guardian.py/re-tool 源码，不碰门禁脚本，不做动态取证，不逐条命令磨预算。一次脚本算完并一次答复。工作目录 /home/t628/projects/ra2-campaign-forge。语料 _r281_lead/insn.tsv；二进制 ra2bench/gamemd.exe；符号 out/reverse/symbols.json。

## 待审命题（逐条给 PASS/FAIL 与实测数字）

P1. insn.tsv 行数 1392706、sha256 前缀 3677ef4c、gamemd.exe sha256 前缀 73201cc0、symbols.json sha256 前缀 4446f4f6。

P2. A 卡写类总数 2385，非栈 367，栈 2018；读源 3628，cmp 97，lea 1203；367 按基址寄存器 esi=218/eax=48/ecx=31/ebx=32/edi=26/edx=12，助记符 mov=366/inc=1；按 A 卡 func_start_fast 口径为 301 个宿主函数。主会话独立口径得到 esi=234/eax=40/ebx=32/ecx=30/edi=26/edx=5（写类集合口径不同），请判断哪组与代码实际口径一致，并指出差异根因。

P3. A 卡 T2 声称 301 宿主中直接 call 0x5d5f30=0、call 0x5d5e10=0，交集宿主 6 且只引用 0xa8b238。主会话用 A 卡函数边界脚本复算得到 call=0/0，但 0xa8b238 引用宿主为 35 而非 6；用 entry+0x2000 窗口复算得到 call 5d5f30=1、5d5e10=1，引用 0xa8b238=152 / 0xa8b23c=16 / 0xabfda0=29 / 0xabfda4=22 / 0xabfdb0=29 / 0xabfdb4=18 / 0xa8b250=6。请给出你自己的复算与对 A 卡 T2 结论是否成立的裁决，说明函数边界口径敏感性。

P4. PE 原始字节独立核验：0x5d5ec7..0x5d5ecf = a1a4fdab005b8b00c3；0x5d5fe6 = 394828；0x697f24 = e8e7def3ff call 0x5d5e10；0x697f29 = 8b4028；0x6991a0..0x6991c0 的 8b4604/8b4828/68d0ef8300/b9c0708800/e8fbe3e8ff 链。

P5. 字面量 0x83efd0 引用 6 处（0x697f31/0x698413/0x698fa6/0x6991b1/0x699822/0x69a62b），0x83efcf 与 0x83efd1 引用 0；call 0x5d5f30=16、0x5d5e10=15。

P6. B 卡裁决 H1（3/5 宿主有严格语义命中，反控 0/5）是否成立？重点核验：0x6990a0 是否确有至少 3 个 NETWORK_INI 主题字符串且调用者 ecx 固定 0xa8b238；0x6994f0 与 0x69a3b0 的所谓 named callees 0x473b10/0x473ba0/0x473c00/0x473c50/0x473d10/0x473ce0 在 symbols.json 文本中是否作为符号名出现。主会话实测：这些 6 位十六进制串在 symbols.json 中出现次数均为 0；但 0x7e16b0 起 CCFileClass 的 17 个 vtable 槽原始值包含 0x473c50/0x473d10/0x473b10/0x473ba0/0x473c00/0x473ce0。请裁决「CCFileClass 命名 callee」表述是否应降级为「CCFileClass 虚表槽地址，符号名未取得」。

P7. B 卡脚本 _r296/cardB.py 第 378-379 行含反引号字符（虽用于替换为单引号），是否违反卡面禁止反引号纪律；报告 _r296/cardB.txt 反引号是否为 0。

P8. 两张卡是否存在未 disclosed 的 OOM 风险（整段 detail=True 反汇编）或孤儿进程；只读脚本静态检查即可。

## 输出格式

逐条 P1..P8 输出 PASS/FAIL 或 DISPUTED、实测数字、依据（地址/字节/文件路径），最后给总裁决：A 卡 H2 是否成立、B 卡 H1 是否成立但需降级哪些表述。不要修改任何文件。
