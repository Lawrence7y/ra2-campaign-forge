# 卡 R293AR-AUDIT · 跨家族只读审计

## 角色
审计员（audit），只读复核，申请 50 轮。

## 待复核命题
1. R293AR-A 的覆写槽取值命题：九张 16 槽表中槽 3/4/5/7/8/10 六项随表覆写、槽 0/1/2/6/9/11/12/13/14/15 十项九表全同；0x7e1964 等于 0x7e195c 加 8；每个覆写槽在九表中的取值集合可由 EXE 文件字节独立复算。
2. R293AR-A 的非 bracket 消费命题：对覆写槽目标值与槽 VA 的 lea、mov、call 寄存器间接、直接 call 同值四类命中计数；其中直接 call 同值只证明代码地址相等，不证明槽内存被读取。检查是否把同值直接调用误写成槽消费。
3. R293AR-B 的上层调用链命题：审计列出的 11 个地址 0x6bd718、0x6bd92f、0x6bdaf4、0x6bdc8c、0x6bdd29、0x6be1b0、0x6bec51、0x7cd8f3、0x7cd912、0x7d4ad8、0x7dc70c，是否各自能由 TSV 直接 call 边连接到 0x7cbe1c 或其四个直接调用者 0x7cbde4、0x7cbdf5、0x7cbe04、0x7cbe13。逐条给 CONFIRMED 或 REFUTED。
4. 过度结论检查：是否把 .text 落点写成运行期虚调用；是否把同值直接 call 写成槽读取；是否把启发式函数入口写成事实；是否把未定位触发写成已闭合；是否把 UNDETERMINED 命名当事实。

## 审计要求（一次到位）
- 一次 python3 here-doc 独立读取 EXE 与 TSV，复算上述数字，不照抄主会话或执行卡报告。
- 校验 VA 到文件偏移换算使用 ImageBase 与节 VirtualAddress，给出 0x7e1964、0x7e195c、0x7cbe1c 的文件偏移。
- 独立建立全量直接 call 边映射并对 11 个候选逐条给边链；不允许只复述执行卡结论。
- 输出 _r293/r293ar/audit/report.txt 与 verdicts.json，每条命题给 CONFIRMED、REFUTED 或 UNDETERMINED 及可复算依据。
- 不改仓库既有文件。最后一行 DONE。

## 输入与基线
- EXE ra2bench/gamemd.exe，ImageBase 0x400000，sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476。
- 指令表 _r281_lead/insn.tsv，sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行。
- 主会话卡片与执行卡产物目录 lead/next_re_20261117_r14/_cards/ 和 _r293/r293ar/。

## 纪律
只读静态审计，不改任何仓库既有文件，不启动 gamemd.exe，不整段 detail 反汇编。所有数字实测。最后一行 DONE。
