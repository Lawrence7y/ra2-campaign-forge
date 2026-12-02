# R293Z 证据记录（2026-12-03）

## 本轮两问两判据

- 问题一（卡 A）：0x58bdc0 的 0x50 槽对象缺口 +0x04..0x07 与 +0x4c..0x4f 在四个调用簇前置的 0x7c8e17 分配器中是否被清零，分配尺寸能否静态确定。
- 判据一：追踪分配点前 push 尺寸参数来源与分配到构造调用间的覆盖写；若尺寸为 dim²×0x50 且无 memset/rep stos/c7 写覆盖缺口，则缺口依赖堆初值。
- 问题二（卡 B）：C20 是否 realpath/inode 双校验，R128/R129 可失败口子能否自然触发。
- 判据二：读 check_disc.py 原文关键词计数和分支，在临时副本上做符号链接/硬链接 inode 变化与内容篡改正反控。

## 子代理交付

- task 1231 hy4flash-free/exec 申请80实跑59轮 OVERTIME（13.4' vs 8'）；产物 _r293/r293z/cardA/；自检 52 PASS/0 FAIL。四处分配点 0x578e8b/0x57a0f1/0x5856e3/0x585d32 尺寸链均为 dim²×0x50，dim 全局 0x89c2dc；缺口覆盖写 0；0x7c8e17 TSV 子串 2833 行中直接 call 2832 + 入口行 1。
- task 1232 hy4flash-free/exec 申请80实跑61轮 error_max_turns 失败，无 summary，仅留中间日志；退避 20 秒后用同卡 --force 重试。
- task 1233 hy4flash-free/exec 同卡重试申请80实跑27轮无 OVERTIME；产物 _r293/r293z/cardB/；自检 16 PASS/0 FAIL。C20 零 realpath/零 st_ino/零 os.stat，仅 normpath 字符串比较；升版顺序绕过为脚本自登记盲区（1409..1415）；R128（423..428）与 R129（433..440）可自然触发；现态 exit 1 仅 C16b。
- task 1234 deepseek/audit 申请50实跑35轮 OVERTIME（9.62' vs 8'）；产物 _r293/r293z/audit/audit_report.md；8 CONFIRMED/1 PARTIAL/0 REFUTED；verdict.json 未落盘但报告含完整判定表。B4 判 PARTIAL：差集实为 391..399 共 9 个，FAIL 文本 8 个源于 repr 截断。

## 主会话权威复算

### lead_recalc（_r293/r293z/lead_recalc.py）30 PASS / 0 FAIL

- exe sha 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476；TSV 1392706 行；分配器直接 call 2832；ctor 直达 4 调用者 rel32 全解码 0x58bdc0。
- 四处尺寸链代数：dim=[0x89c2dc]、imul、lea [x+x*4]、shl 4 全部命中，即 dim²×5×16=0x50×dim²。
- 四处分配→ctor 窗口各 10 条指令，缺口写 0；HeapAlloc 0x7c94ab push 0（dwFlags=0 无 HEAP_ZERO_MEMORY）、0x7c94b3 call [0x7e1278]。
- PE 字节锚点 6 处 PE raw == TSV；B4 AST 差集 387 节/378 floors/差 [391..399] 共 9 个。

### audit_recalc（_r293/r293z/audit_recalc.py）20 PASS / 0 FAIL

- gate sha 2aa53930f5d1ca9dec8838ec29de6a232bdc5e65f544000cb40ae90db5276019，1542 行；realpath/st_ino/os.stat 全 0；normpath 6 词元。
- C20 边界注释 1413..1415 三行在；normpath 比较在 1496/1504；R128 423、R129 433 在；现态 exit 1 唯一 FAIL C16b，FAIL 文本 ids 391..398（8 个截断），AST 真差集 391..399（9 个）。

## 跨家族审计采纳的订正

- 审计 A4 加强：分配走 KERNEL32!HeapAlloc，dwFlags=0，运行时不保证清零；卡 A 的「静态未初始化」升级为「运行时语义也不清零」。
- 审计 A3 精度：总分配字节 = 0x50×dim²（运行时值），每槽步长 0x50 静态可证；不能说「分配了 0x50 字节」。
- 审计 B4：unpinned 真差集 391..399 共 9 个，FAIL 文本列 8 个是 check_disc.py:1111 的 repr(_unp16[:8]) 截断；R129 现态 claims-none 19 条（非历史 14 条）。
- 审计 B1 措辞：C20 是「完全没有」realpath/inode 校验，而非「双校验降级」。
- 流程瑕疵（非结论错误）：卡 B run_experiments.py 的 R129 实验动作与 EVIDENCE 第 6 节文字描述不一致，两者均能自然触发，方向不变。

## 结论

- 0x58bdc0 的 8 字节缺口在四个调用簇内均无覆盖写；前置分配为 dim² 个 0x50 槽的网格数组整体分配（dim=[0x89c2dc] 运行期值），HeapAlloc dwFlags=0 不清零，缺口静态与运行时语义均未初始化。
- C20 仅做 normpath 三方字面量路径一致性比对，无 realpath/inode 校验；「建更高版本目录不改指针 ⇒ 全绿」是脚本自登记盲区（1409..1415），链接 inode 变化对 C20 不可见。
- R128/R129 是 claims-none 行的两道可失败口子（产物自述行禁止、校验式真跑），均可只改副本内容自然触发 FAIL。
- 现态门禁 exit 1，唯一 FAIL C16b；真差集 391..399 共 9 个（FAIL 文本 8 个为截断）。R137「5 FAIL」及 COMPACT_STATE 旧 exit 0 均过期。

## 未取得

- dim=[0x89c2dc] 运行期值、缺口实际堆内容、[0xabed10] 别名须 win-main 动态取证，t628 静态不自称。
- C16b 重钉（391..399 纳表）与 194/195/274..277 六节号空缺口径确认为下一轮门禁待办；F23/F35/F24/F29 次优先，coverage.tsv/function_atlas.tsv 不可读，禁止预估回填。
