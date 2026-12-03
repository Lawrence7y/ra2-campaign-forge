# 卡 R293AQ-AUDIT · 跨家族只读审计

## 角色
审计员（audit），只读复核，申请 50 轮。

## 待复核命题
1. R293AQ-A 的同族表结构命题：九张表 0x7e195c、0x7e1964、0x7e6114、0x7ea6fc、0x7ed404、0x7edfb4、0x7eff54、0x7f0344、0x7f1094、0x7f3058 中，0x7e1964 等于 0x7e195c 加 8；从 0x7e195c 起算 18 dword 槽 [1] 为 0x7fab38 落 .rdata；0x7e1964 表 16 个 dword 全落 .text；十项全同槽为 0/1/2/6/9/11/12/13/14/15，六项覆写槽为 3/4/5/7/8/10。
2. R293AQ-A 的严格口径交叉引用命题：call 寄存器间接（助记 call 开头且操作数含方括号）的 TSV 总数，以及其中操作数含九张表基址或其近邻位移的命中数；判定是否可静态定位到某槽的间接调用。
3. R293AQ-B 的装载链命题：0x7c9712 push dword ptr [0xb78bc0]、0x7c9718 call 0x7d107d、0x7c9761 mov [0xb78bc0],eax、0x7c9776 mov [ecx],eax、0x7c9778 add dword ptr [0xb78bbc],4；0xb78bc0 操作数级引用 10 条、0xb78bbc 6 条，call/jmp 操作数 0 条；间接 call/jmp 背景 23547 行中含端点的为 0；消费点静态不可定位。
4. 过度结论检查：是否把九槽零写成运行期未使用；是否把静态数据槽写成函数入口或运行期虚调用；是否把启发式序言当作函数定名；是否把未定位的消费点写成已闭合；是否把 UNDETERMINED 命名当事实。

## 审计要求（一次到位）
- 一次 python3 here-doc 独立读取 EXE 与 TSV，复算上述数字，不照抄主会话或执行卡报告。
- 校验 VA 到文件偏移换算使用 ImageBase 与节 VirtualAddress，给出 0x7e195c、0x7e1964、0xb78bc0、0xb78bbc 的文件偏移。
- 输出 _r293/r293aq/audit/report.txt 与 verdicts.json，每条命题给 CONFIRMED、REFUTED 或 UNDETERMINED 及可复算依据。
- 不改仓库既有文件。最后一行 DONE。

## 输入与基线
- EXE ra2bench/gamemd.exe，ImageBase 0x400000，sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476。
- 指令表 _r281_lead/insn.tsv，sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行。
- 主会话与执行卡产物目录 _r293/r293aq/。

## 纪律
只读静态审计，不改任何仓库既有文件，不启动 gamemd.exe，不整段 detail 反汇编。所有数字实测。最后一行 DONE。
