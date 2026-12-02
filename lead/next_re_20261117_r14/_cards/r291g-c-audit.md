# R291G-C — R291G 两张执行卡结论的跨家族只读复核

身份：audit，家族 deepseek，provider magpie-anthropic，model work/cn:deepseek-v4.1-flash。上限 50 轮，只读复核，一次报告交付。

工作目录：/home/t628/projects/ra2-campaign-forge
待审产物：_r291/r291g/cardA.py、_r291/r291g/cardA.txt、_r291/r291g/cardB.py、_r291/r291g/cardB.txt
只读语料：_r281_lead/insn.tsv、out/reverse/symbols.json、ra2bench/gamemd.exe
禁止修改任何文件，禁止碰门禁脚本，禁止动态取证。

## 待复核命题

P1 cardA T1/T2 的六个构造函数边界与虚表写锚点是否可由 TSV 与 PE 字节复现；首条指令正控 pass=False 是否只是卡面预设过窄，而非数据错误。
P2 cardA T3 修订后 call 0x5d7590 六条与紧随八条内无对象 +0x28 写是否成立；修正前的 count=0 是否为大小写解析错误。
P3 cardA T5 裁决“构造函数体内无对象基址 +0x28 写、H1 被排除但 H2 未确认”是否成立；两个 [esp+0x28] 是否确属栈局部而非对象字段。
P4 cardB T1/T2 的六调用点、六虚表常量、调用区无条件跳、H2 直线顺序执行裁决是否成立。
P5 cardB T3 无间接跳转/跳表、唯一 jmp 为 0x5d7d3a 循环回边是否成立。
P6 cardB T4 的 detail/TSV 一致条目 120/120 是否成立；摘要行曾出现 0/120 是否为搜索口径误报。
P7 主会话补充发现：0x5d5bba mov dword ptr [esi+0x28], edx 位于六构造函数共同调用的 0x5d5b60 函数体内，按 PE 字节 895628 与 TSV 可复现；该发现是否推翻 cardA “+0x28 站点在构造函数与工厂窗口之外未识别”的边界限定，但不推翻“构造函数体内无对象基址 +0x28 写”。
P8 是否存在反引号、OVERTIME、编造数字或未声明的运行期推断。

## 输出要求

一次脚本读取全部相关文件并输出 P1..P8 的 PASS/FAIL/边界说明与可复算命令；报告写 _r291/r291g/audit.txt，禁止反引号，数字先实测再填。主会话将独立复算所有结论。
