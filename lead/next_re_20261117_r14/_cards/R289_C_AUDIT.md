# R289-C-AUDIT：对 R289「TechnoClass+0x21c 是 HouseClass*」结论的只读复核

你是异族审计员（deepseek）。只读，只认字节，不要替任何人辩护。工作目录 /home/t628/projects/ra2-campaign-forge。文件 ra2bench/gamemd.exe，ImageBase 0x400000。可用 python3 + capstone + pefile，可复用 _r287b/lib.py 的 rd/dis/r2o/sec_of。已有指令语料 _r281_lead/insn.tsv（四列 TSV：8 位十六进制地址 / 十六进制字节 / 助记符 / 操作数）。

## 被审结论（R289 主会话，逐条给判定 CONFIRMED / PARTIAL / REFUTED）

A1. 0x7f4960 的 RTTI 是 .?AVTechnoClass@@，且 0x6f4500 是 TechnoClass 构造函数：0x6f450d c7 06 60 49 7f 00 写 [esi]=0x7f4960，0x6f4515/0x6f451c/0x6f4523 依次写 +4/+8/+0xc = 0x7f4944/0x7f493c/0x7f4934（同 RTTI）。
A2. 同一构造函数 0x6f4610 89 9e 1c 02 00 00 把 +0x21c 清 0，0x6f4616 88 9e 1a 04 00 00 把 +0x41a 清 0，随后 0x6f4623/0x6f462c 用 call dword ptr [edx+0x10] 把 this 登记进容器 0xa8ec78（RTTI 0x7e17ac = DynamicVectorClass@PAVTechnoClass）。
A3. 0x7f4960 的槽 9 = 0x6f3f40。该函数 0x6f3f43 8b 86 1c 02 00 00 读 +0x21c，0x6f3f49 85 c0 + 74 18 判空，0x6f3f4d 39 05 4c 3d a8 00 把它与全局单例 [0xa83d4c] 比较，相等时 0x6f3f55 写 +0x41a=1，不等时 0x6f3f5e 写 +0x41a=0。
A4. [0xa83d4c] 是玩家本位 HouseClass*：0x688109 89 2d 4c 3d a8 00 把 ebp 存入，ebp 来自 0x687fc3 call 0x4f54a0 的返回值（0x687fc8 mov ebp,eax），而 0x4f54a0 在 0x4f5dcc c7 45 00 a0 a8 7e 00 写 [ebp]=0x7ea8a0，其 RTTI 是 .?AVHouseClass@@。同一站点 0x68810f c6 85 ed 01 00 00 01 把该 House 的 +0x1ed 置 1。
A5. 因此 TechnoClass+0x21c 的类型是 HouseClass*（所属方指针），R288「+0x21c 是标量、零处指针形态」的结论被推翻。
A6. HouseClass ctor 0x4f54a0 在 0x4f56e5/0x4f56eb 把 +0x1ec/+0x1ed 清 0（ebx=0，ebp=this），所以 0x50b6f0 模式 0 分支的 ([+0x1ec]||[+0x1ed]) 是「该 House 是否人类/本位玩家」判定。
A7. 0x7018c0 是 TechnoClass 的 setter：0x7018c0 8b 44 24 04 取参数，0x7018c4 写 [ecx+0x21c]，随后与 [0xa83d4c] 比较并写 +0x41a。

## 必须做的复核（每条给地址与字节，不许只给结论）

1. 逐条把 A1..A7 里的十六进制字节自己读一遍，指出任何一处字节不符。
2. 反控一：确认 +0x21c 不是「多类共用偏移」被误判成同一类。请独立统计全语料里「目的操作数是 dword ptr [reg+0x21c]」的写站点总数并列出地址，说明其中哪几处能证明属于 TechnoClass（依据：所在函数写 vptr 0x7f4960、或所在函数地址等于 0x7f4960 的某个槽值、或所在函数写 +0x41a）。不可归属的有几处。
3. 反控二：能否找到任何一处把 [X+0x21c] 读进寄存器后直接用该寄存器做内存基址（形如 [reg] / [reg+disp] / [reg*4]）的站点？如果有，给出地址；如果没有，明确写「全语料 0 处直接解引用」。
4. 检查 0xa83d4c 的写站点是否只有 4 处（0x52d9de、0x685231、0x688109、0x68ace9），并说明 0x685231 与 0x68ace9 各写入什么来源。
5. 指出 A4 里「0x688109 的存储被 [esp+0x10]==0 门控」是否成立：给出 0x6880ff 与 0x688107 的字节。这一段判断该 House 是不是「第一个/本位玩家」。
6. 如果你认为 A5 的推翻过强（例如 +0x21c 在别的类里确实是标量），请给出反例地址与字节，并说明这会不会影响 TechnoClass 的结论。

## 交付

报告直接写在回复里，格式：判定表（A1..A7 + 反控 1..3 各一行，CONFIRMED / PARTIAL / REFUTED + 一句依据），然后是你自己算出的关键数字（写站点数、可比对地址数、直接解引用数）。不要修改任何文件。
