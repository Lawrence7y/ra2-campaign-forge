# R291H-C — 跨家族只读审计（R291H 静态本体证据）

身份：audit，家族 deepseek，provider magpie-anthropic，model work/cn:deepseek-v4.1-flash。申请 50 轮，一次到位，禁止逐条命令磨预算。

工作目录：/home/t628/projects/ra2-campaign-forge
只读语料：_r281_lead/insn.tsv；out/reverse/symbols.json；ra2bench/gamemd.exe；_r291/r291h/cardA.py、cardA.txt、cardB.py、cardB.txt、lead_recalc.py、lead_recalc.txt
禁止修改任何文件；报告写 _r291/r291h/audit.txt（唯一允许写入）。

## 待审计主张（全部由主会话实测得到）

P1. gamemd.exe sha256 = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476；ImageBase = 0x400000；.text RVA/文件偏移 = 0x1000/0x1000。
P2. insn.tsv 共 1392706 条指令。
P3. 全库 call 0x5d5b60 恰 7 处：0x5c0df3、0x5c6173、0x5ca653、0x5cb3c3、0x5c5d03、0x5c9403、0x5c1494。
P4. 六个工厂 0x5d8170/0x5d81b0/0x5d81f0/0x5d8230/0x5d8270/0x5d82b0 体内直接 call 0x5d5b60 为 0 条；它们经派生构造函数中转。
P5. 共享基类 0x5d5b60 入口 mov eax,[esp+4]；sub esp,0x6c；+0x28 写为 0x5d5bba mov [esi+0x28],edx；edx 来自 0x5d5bad mov edx,[esp+0x94]；按栈深推算该槽为入口参数 +0x10（第 4 栈参数）。
P6. 0x5d5bba 原始 7 字节为 89 56 28 e8 ce ea 1d。
P7. 六次工厂对应构造的 +0x28 源均为入口实参寄存器（前五 eax←[esp+0x14]、第六 edx←[esp+0xc]），无栈局部/全局/常量；类型不可静态确定。
P8. 0xabfd70 引用 33 条、0xabfdb0 引用 29 条；0xabfd71/0xabfdb1 错位引用 0 条。
P9. 0x5d7ce0 自身既写 0xabfd70（0x5d7cfd mov byte ptr [0xabfd70],cl）又读 0xabfdb0 作循环边界（0x5d7d1a cmp esi,[0xabfdb0]）。
P10. 0xabfdb0 是标量计数而非向量：0x5d7c14 为 inc dword ptr [0xabfdb0]。
P11. 0x5d7ce0 内 call 0x5d7590 恰 6 处（0x5d7d5a/0x5d7d86/0x5d7db2/0x5d7dde/0x5d7e0a/0x5d7e36），虚表常量写点 0x5d7d45/0x5d7d6c/0x5d7d98/0x5d7dc4/0x5d7df0/0x5d7e1c 与之对齐；错误起点 0x5d7d00 起 0xc0 范围内 call 0x5d7590 仅 3 处。
P12. 主会话 lead_recalc.py 62 项检查全部 PASS。

## 审计要求

用一条 python3 脚本一次复算 P1..P12 并输出逐项 PASS/FAIL、关键中间值；随后对 cardA.txt/cardB.txt 的正文结论逐条对照（不要逐条命令）。报告写 _r291/r291h/audit.txt，包含：每项主张的复核值、是否与 cardA/cardB 自洽、发现的任何矛盾或夸大、总判定。禁止把静态推断写成运行时已验证。报告禁止反引号。

## 纪律

- 一次脚本算完所有审计项，禁止逐条命令磨预算。
- 只读审计，不得修改任何既有文件（除 audit.txt）。
- 不碰门禁脚本，不读 harness/server.py/re_guardian.py/re-tool 源码，不做动态取证。
