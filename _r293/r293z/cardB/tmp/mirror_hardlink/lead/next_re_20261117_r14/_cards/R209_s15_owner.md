# R209 第 15 段 执行卡 C：1070 条「非 RTTI 槽可达」调用边的真实归属（用 objdump 精确指令边界 + CFG 祖先上溯）

角色：exec / executor（work/cn:hy4flash-free）
预算：8 分钟。必须一条命令出全部证据，禁止拆成多次单点命令。

## 环境
- 二进制：/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- PE 映射助手：/home/t628/projects/ra2-campaign-forge/_r185/pe185.py（RAW、r2o、dw、where、cstr、B[段名]）
- 已有离线反汇编文本（不必重新生成）：/tmp/od_s14.txt（GNU objdump 对 .text 的完整反汇编，67 MB）
  行格式示例：两空格 + 地址 + 冒号 + TAB + 十六进制字节 + 若干空格 + TAB + 助记符/操作数。
  注意：机器码过长时 objdump 会折行，续行形态是「地址: TAB 纯十六进制字节」，没有助记符 —— 解析时必须把续行归并到上一条指令，否则会低估指令长度。
- 交叉校验工具：python3 + capstone（只用 disasm_lite 或 count=1 的 detail）
- 产物写 /home/t628/projects/ra2-campaign-forge/_r209/x_s15_owner.json 与 x_s15_owner.txt

## 防 OOM 硬红线（违反即作废）
- 严禁对整段 .text 开 capstone detail=True 一次性 md.disasm()；只用 disasm_lite 或对单个地址 count=1 的 detail。
- 读 /tmp/od_s14.txt 时逐行流式解析，不要一次性把 67 MB 变成大对象列表后再多次深拷贝。
- 每条命令带 timeout，结束前 ps 确认无孤儿进程。

## 已知前提（直接使用，不要重新取证）
- .text = 0x401000..0x7e1000。objdump 共 1,392,516 条指令、83,259 条 call+jmp 边。
- 12 个数学表消费者函数及其直接调用边数：sqrt_a 0x4cac40=568、sin_a 0x4cacb0=152、cos_a 0x4cad00=165、tan_a 0x4cad50=255、asin_a 0x4cad80=4、acos_a 0x4cadb0=5、sin_b 0x4cb150=3、cos_b 0x4cb1a0=3，合计 1155。
- 其中 85 条站点所在的函数已被 VC6 RTTI 归属到类（严格覆盖口径），其余 1070 条站点所在函数不在任何 vtable 槽里。
- VC6 RTTI 规则：.rdata 中某 dword == COL 地址，则 vt = 该 dword 位置 + 4 为 vtable 首槽；槽内指向 .text 的 dword 即槽函数；COL+12 = pTypeDescriptor，名字指针在 pTypeDescriptor+8，形如 .?AV... 或 .?AU...。

## 要做的事（一次跑完）

### T1 精确指令边界与边表（用 objdump，归并续行）
输出：指令数、call 站点数、jmp 站点数（与上面的 1,392,516 / 83,259 对照，若不等必须说明口径差异）。
反控：随机抽 50 个地址，检查 objdump 的「下一条指令地址 - 本地址」是否等于本行机器码字节数（归并续行后）。必须 50/50 通过，否则报出不符项。

### T2 函数边界集合（本轮核心方法，禁止用「最近边界」含糊口径）
构造「有效函数起点」集合 ENTRY：
  (a) 所有 call/jmp 的直接目标（且在 .text 内）；
  (b) 所有 vtable 槽函数地址（RTTI 重建的 1214 张表全部槽，含槽 0）；
  (c) 位于「填充段之后的首条指令」的地址，填充段定义为连续 1 字节及以上的 0xCC 或 0x90 指令序列；
  (d) .text 段首 0x401000。
对每个起始地址，函数体 = 从该地址按 objdump 指令序列前进，直到遇到 ret / ret N / jmp（无条件）为止（含该条）；若中途命中另一个 ENTRY 成员，则视为函数结束于该成员前一条（记录这种「嵌套/重叠」计数）。
输出：ENTRY 大小、函数总数、函数体长度中位数与分位数、重叠计数、以及 12 个消费者函数的函数体条数与字节数（与已知的 92/314、36/112、24/86、26/90 之外的 8 个对照）。

### T3 1070 条边的归属
对 1155 条边（call 指向 12 个消费者函数的站点集合），逐条判定其所在函数 = 满足「函数起点 <= 站点 < 函数终点」的唯一函数。
若落在多个重叠函数体里，优先取起点的最大者（最内层），并在 notes 里记录这种歧义条数。
输出：能唯一归属的条数、歧义条数、失败条数；按 12 个消费者分桶给出归属函数去重数。

### T4 祖先上溯到 RTTI 槽函数
对 T3 得到的每个非 RTTI 归属函数，做 BFS 上溯（沿 call 边反向，最多 6 层），找最近的「在 vtable 槽里」的祖先函数。
输出：
  - 找到 RTTI 祖先的函数数与边数（边数按该函数承载的调用边数加权）；
  - 每个成功案例给：站点数 + 起点函数 + 层数 + 祖先函数地址 + 类名 + 槽号；
  - 找不到的条数，并给出这些函数是否属于「无调用者」集合（即反向边为空，说明只可能是入口/回调）。
  - 汇总：加权后 RTTI 可归属边数 / 1155 的比例，以及外推到 .text 全体的说明。
反控：对已知的 85 条（严格口径已归属）边，本流程必须也能归属到同一个类；若不能，报出差异条数与样例。

## 输出格式
JSON：{t1:{...}, ctl_instr_len:{pass:50,fail:[]}, t2:{entry_size,func_count,quantiles,overlap,consumers:[...]}, t3:{unique,ambiguous,failed,by_consumer:{...}}, t4:{found_funcs, found_edges, examples:[[...]], notfound, notfound_no_caller, weighted_ratio, ctl85:{match,mismatch,samples}}, notes:[]}
txt：人读摘要 + 全部关键数字。
诚实要求：做不到写 not_determined，禁止估算，禁止用「最近边界」代替 T2 口径。
