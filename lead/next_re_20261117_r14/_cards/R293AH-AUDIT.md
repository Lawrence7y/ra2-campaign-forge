# 卡 R293AH-AUDIT · 跨家族只读审计（audit，不执行写入）

## 角色
审计员（audit）。只读复核，不得修改 _r293/ 下任何既有文件、不得写仓库文件；允许在 /tmp 写临时脚本并用后删除。用一条 python3 here-doc 一次性复算全部结论，禁止逐条命令磨轮次。请申请 50 轮。本卡必须一次到位给出 C1..C10 全部判定，不要逐条分命令。

## 复核对象
两张执行卡产物：
- _r293/r293ah/cardA/report.txt 与 summary.json（任务 1264）
- _r293/r293ah/cardB/report.txt 与 summary.json（任务 1265）
权威输入：gamemd.exe（sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476）、_r281_lead/insn.tsv（sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行，ImageBase 0x400000）。主会话独立复算：_r293/r293ah/lead_recalc.py 与 lead_recalc.json（116 PASS/0 FAIL）。

## 复核项（每条给 CONFIRMED / REFUTED / PARTIAL 及实测数字）
C1 两卡是否越界：未启动 EXE、未动态采样、未整段 detail 反汇编、只写各自目录、无孤儿进程声明；summary.json 与 report.txt 是否都 DONE。
C2 虚表本体：独立从 EXE raw 0x3e1964 读 64 字节并解 16 项，复算 cardA 的 16 目标列表全等，目标均落 .text；核对 0x7e19a4 不是第 17 项且 TSV 零命中。
C3 imm32 64197e00 引用：cardA 报 4 处（0x40d1b2 全局写、0x40d295 [ebx]、0x5bda4a [esi]、0x5be0ad [ebp]）；独立复算总数和字节，判断是否只有 0x40d1b2 写 0x87f7e8、其余 3 处写别的对象。禁止把 4 处都说成 0x87f7e8 写。
C4 虚表项直接调用：cardA 报 E8/E9 到 16 目标计数是否全 0；独立复算。若非零，逐目标给出数字。
C5 cardA task5 口径：报 ff5x/ff9x disp 0..0x3c 共 8416、ff51/ff91 ecx 共 1108、前 12 指令含 b9e8f78700 共 106、mov ecx,0x87f7e8 共 3691；独立抽复算至少 3 个数字。特别核查 sample 0x4184c5 的 nearest_ecx_writer 实为 0x4184bb mov ecx,eax（8bc8），不是 b9e8f78700；106 是否是“窗口内曾出现 imm”而非“最近写者为该 imm”。按最严格口径给出独立计数，若 cardA 结论“未发现通过 vptr 分派”仍成立则标 CONFIRMED 但注明口径订正。
C6 0x42d204 调用链：cardB 报 0x583180 两调用点 0x42d1c9/0x42d1e4、出参槽 [esp+0x24]/[esp+0x2c]、读取点 0x42d1ce/1d2/1e9/1ef/200/202/204；独立核对锚点字节与栈偏移，判断 0x583180 出参写是否静态不可闭合（0x5831d5 写本地 esp+0x1c、0x5831f0 mov [ecx],eax 是错误分支写）。
C7 call [reg+0x84] 口径分歧：cardB 报 call84_direct_count=1130、call84_edx_count=636、other_ff_count=494；主会话宽口径统计 1491（ModRM 0x50..0x57/0x90..0x97 + disp=84）、精确 ff92/edx 口径另计。独立复算：列出 ff90..ff97 + disp84 总数、ff92 + disp84 总数、其它 ffxx + disp84 总数；判断 1130+494=1624 与 1491 的口径差来自哪里，给出正确的可复算口径。
C8 [reg+0x84] 语义写：cardB 报 store89=15、read8b=44、storec7=1、semantic_store_total=16；主会话精确机器码口径 6 条。独立复算两者分别的数字并解释口径差异，禁止把 0x484 计为 0x84。
C9 0x84 与虚表：cardB 报 16 项虚表仅覆盖 disp 0..0x3c、0x84 超出、v17 零；独立确认，判断 0x42d204 的分派对象是否不能直接等同于 0x7e1964 vptr。
C10 正反控与未决项：cardA 12 正/4 负全 PASS，cardB 8 正/4 负全 PASS，主会话 116 PASS/0 FAIL；独立验证至少 10 条锚点（含 0x7e1964 raw、0x40d1b2、0x583180、0x5831f0、0x42d1ce、0x42d204），并判断未决项只写 win-main 动态项、无臆造字段名。

## 输出
写 _r293/r293ah/audit/report.txt 与 report.json，每条 C1..C10 给判定与实测数字，最后一行 DONE。禁止预估数字，禁止照抄卡面；所有结论由原始数据复算。
