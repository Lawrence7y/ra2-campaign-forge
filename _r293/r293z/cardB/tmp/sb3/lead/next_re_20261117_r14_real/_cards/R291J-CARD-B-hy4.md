# R291J 静态本体取证卡

轮次：R291J（第291轮第四次静态本体推进）
工作目录：/home/t628/projects/ra2-campaign-forge
产物目录：_r291/r291j/
数据基准：ra2bench/gamemd.exe，sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，ImageBase=0x400000，insn.tsv 在 _r281_lead/insn.tsv，symbols.json 在 out/reverse/symbols.json。

全局纪律：
1. 一次取证纪律：用一条 Bash 命令一次输出全部证据（反汇编/字节/符号/sha256/行数/正反控），禁止拆成逐条单点命令。
2. 禁止反引号出现在任何输出文件与卡片正文（此卡本身就无反引号）。
3. 禁止对整段 .text 开 capstone detail=True 全量 disasm；用 disasm_lite 或 <=64KB 分块，仅目标地址单独 detail=True。
4. 所有脚本必须带正反控自测，数字先实测再填，禁止预估；后台命令带 timeout，收口确认无孤儿进程。
5. 交付：脚本 + 文本结果写入产物目录，最后一行输出 SUMMARY 行数与 PASS/FAIL。

任务号：1144
角色：exec（hy4flash-free，申请 80 轮）

问题：Megawealth 虚表 0x7ee5f4 的前五个槽（0x5c9440、0x5c0e30、0x5c0e40、0x5c0e50、0x5d62c0）各自的函数形态为何？slot0 是否表现为标量虚析构、其余槽是否表现为成员函数？本项为独立证据检验卡 A 的候选解释，不得直接照抄卡 A 的结论。

代答判据：若 slot0 函数体含 call 0x5d5d20 且 ret 4（this 析构语义），其余四槽无此形态，则支持「slot0=虚析构」；若多槽均含此形态或 slot0 无此形态，则推翻。

必须产出（一条命令一次完成）：
1. symbols.json 中 Megawealth 的 vfuncs[0:5] 与 PE 0x7ee5f0 起的 dword[1:6] 逐字一致性。
2. 五个函数各自入口后 0x30 字节的 PE hex dump + insn.tsv 窗口（若有），标出 prologue、call 0x5d5d20、ret imm8、test byte ptr [esp+8],1 等关键形态。
3. 全 insn.tsv 中对五个函数入口的静态直接 call/jmp 计数，以及这三个地址作为虚表槽出现的次数。
4. 对六 Initializer 虚表前五槽做同样形态统计（仅计数与 ret 形态，不展开全部字节），作为对照：Initializer 虚表 vfunc_count=2，若其槽0 也呈 ret 4 + call 0x5d5d20 则需重新审视判据。
5. 正反控：错位入口 +1 / -1 的引用计数；slot0 错认成普通成员函数的反证；sha256 与 JSON 单类命中复核。
6. 结论：逐槽给出 DIRECT_EVIDENCE / STATIC_INFERENCE / UNDETERMINED 三级标注，不混写。

交付文件：_r291/r291j/cardB.py、_r291/r291j/cardB.txt。文本末尾输出 SUMMARY 与 PASS/FAIL。
