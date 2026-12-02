工作目录 /home/t628/projects/ra2-campaign-forge。纯只读跨家族审计，禁止启动 gamemd.exe，禁止修改任何文件（输出仅写 _r293/r293y/audit/ 下你自己的报告）。所有卡面文本无反引号。

审计对象：三张 hy4flash-free 执行卡 1226（_r293/r293y/cardA/）、1227（_r293/r293y/cardB/）、1228（_r293/r293y/gate/）的结论。

数据：PE ra2bench/gamemd.exe（sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476）；指令表 _r281_lead/insn.tsv（1392706 行，格式 VA hexbytes mnemonic operands，按 VA 升序）；RTTI out/reverse/symbols.json；门禁 lead/next_re_20261117_r14/check_disc.py。

方法：一次脚本运行输出全部证据、统计、正反控；pefile 取 .text BASE=0x401000，raw 切片做字节权威；TSV 指令边界；call 目标 va+5+signed32（小端有符号）；禁止整段 md.detail=True。

【R293Y 跨家族审计 · 三卡结论核验】
待核主张：
A1: 三个调用点 0x578ea7、0x57a109、0x5856ff 的 E8 目标均为 0x58bdc0，对象来自 0x7c8e17 堆分配，函数范围内缺口写 0。
A2: 0x58bdc0 的 +0x38 清零字节 894838、+0x4a=1 字节 c6404a01；0x585d4e 负向对照缺口写 0。
B1: TSV 全量 mov disp4/0x4c 写 7781 条，真正归因网格槽对象的写 0；0x58bdc0 无 vptr 写（c7 仅 [eax+0x40]=-1）。
B2: 窗口 0x59e533..0x59e62f 两循环网格槽仅触 +0x38 与 +0x4b、弹出对象仅触 +0x24/+0x38/+0x11a/+0x11b；0x59e2ea 字节 8b4c1138、正控 0x58bdef 894838、0x58be0e c6404a01、负控 0x5f1966 8b4e38 均 PE raw 等于 TSV。
C1: check_disc exit_code=1、唯一 FAIL 为 C16b（unpinned 8>2）、C11 机器检查 ok=0 fail=0 frozen-unverifiable=12 claims-none=19；R137『5 FAIL』已过期。
C2: 12 个 C11 id（3/4/11/12/13/14/15/17/22/26/27/28）第 7 列均以「无」开头，claims-有 路径结构性不可达；可失败口子仅 R128/R129，当前均不触发。

必做：逐条 A1/A2/B1/B2/C1/C2 独立复算并给 CONFIRMED/PARTIAL/REFUTED；特别验证三个调用点 rel32 小端解析、0x58c2c0 网格槽返回值不得误归为构造对象、C11 12 id 与 FAIL 计数；若无法静态确定，明确静态不可判。报告无反引号。最终给 PASS/FAIL 计数与 sha256。一次到位，禁止逐条命令磨预算。
