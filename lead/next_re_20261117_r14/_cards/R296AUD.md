# 卡 R296AUD · R296 两张执行卡的跨家族只读审计（audit, t628 本机）

## 身份与硬约束
你是只读审计员（audit），只核对已落盘的产物与原始语料，不写产物文件、不启动 gamemd.exe、不开 capstone detail 全段扫描。全程一条命令输出全部审计结果，禁止逐条单点命令磨轮次。结束时打印 DONE。

## 审计对象
- 执行卡 A：/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/R296A.md
- A 产物：/home/t628/projects/ra2-campaign-forge/_r296/r296lead/R296A_REPORT.md 与 R296A_result.json
- 执行卡 B：/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/R296B.md
- B 产物：/home/t628/projects/ra2-campaign-forge/_r296/r296lead/R296B_REPORT.md 与 R296B_result.json
- 主会话独立复算：/home/t628/projects/ra2-campaign-forge/_r296/r296lead/lead_recalc.py、lead_recalc.txt、lead_followup.py、lead_followup.txt
- 原始语料：ra2bench/gamemd.exe、_r281_lead/insn.tsv、out/reverse/symbols.json、_r293/lib293.py

## A 组审计项（逐条 PASS/REFUTED，给出原始证据地址与裸字节）
A1 六个 vtable_va 0x7eeebc/b0/a4/98/8c/80 是否各唯一命中 symbols.json 的 Initializer 子类，slot1 地址是否为 0x5d8170/0x5d81b0/0x5d81f0/0x5d8230/0x5d8270/0x5d82b0。
A2 六个 slot1 函数体是否各 22 条指令、零 mov 字段写入、入口字节 6a40 五例与 6844030000 一例。
A3 六个 slot1 的第二直接 call 目标是否互异且为 0x5c0dd0/0x5c6150/0x5ca630/0x5cb3a0/0x5c5ce0/0x5c1470，分配 call 是否全为 0x7c8e17。
A4 A 报告 VERDICT=H2 是否与其自身数据一致：六个写入集合全空、tail-jmp 机制被证伪；判定其措辞是否误导（应区分机械空集与机制证伪）。
A5 A 的正控两例与负控两例是否可复算。

## B 组审计项
B1 0x5d7590 函数体是否 472 条、入口 81ec14010000、单一 ret 0x5d7cc8、三条间接 call 0x5d79d0/0x5d7b16/0x5d7bcc。
B2 三条间接 call 前最近同寄存器加载是否与 B 报告一致，尤其 0x5d79be mov edx,[ecx]（8b11）与 0x5d7b0a mov eax,[0xabfda0]（a1a0fdab00）。
B3 八个全局地址访问计数是否与 B 报告一致（按操作数文本含 [0xabcdef] 统计），写操作合计 30 条是否可复算。
B4 全语料直接 call/jmp 入边是否恰好 6 个且等于 0x5d7ce0 内六点。
B5 B 裁决 H1 是否符合卡面定义（有 ecx 别名虚调用 + 有全局写），但须指出 0x5d79d0 的 ecx 来自 esp+0x78 栈槽、字面量 0x7ea5f4 由 0x5d761d 写入；查 symbols.json 中 0x7ea5f4 是否为 INIClass，0x830a18 字符串是否为 MPModesMD.ini，0x7eed20 是否为 DynamicVectorClass of MultiplayerGameMode。判断 B 报告把 ecx 别名描述为传参对象 vptr 是否构成过度归因。

## 附加提醒（若时间允许）
主会话 lead_followup 20/20 PASS 是否可复算；有无产物数字与原始 TSV/PE 不一致；有无把静态结构误当运行期对象身份的措辞。

## 输出
一条命令打印每组每项的 PASS/REFUTED 与关键证据（地址+裸字节+计数），最后打印 TOTAL 与 DONE。不得修改任何文件。
