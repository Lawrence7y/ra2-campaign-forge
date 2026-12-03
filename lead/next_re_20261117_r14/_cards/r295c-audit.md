# R295C-AUD — 静态本体两卡结论跨家族只读审计（deepseek/audit，50 轮）

工作目录：/home/t628/projects/ra2-campaign-forge
只读来源：_r281_lead/insn.tsv、_r295c/a/cardA.txt、_r295c/a/cardA.py、_r295c/b/cardB.txt、_r295c/b/cardB.py、ra2bench/gamemd.exe。
产物目录 _r295c/audit/ 自建。全文无反引号，全 LF，CR=0。你只做只读核对，绝不修改四件套或任何源产物。

## 需要逐条裁决的主张（必须给出 PASS 或 REFUTED 及实测数字）
P1 卡A主张：0x5c5a30 / 0x477be0 / 0x5c5a80 三个初始化体各自首个 ret 前 18 条指令，写内部 vt 0x7ee390 / 0x7e4db8 / 0x7ee3b0 到 [esi]，读 [esp+4]/[esp+0xc] 栈参数；0x53ecb0 首个 ret 前 13 条指令，只写 [eax+0..9]=0xff、无栈参数、无 vt。请独立从 insn.tsv 复算指令数、ret 地址、写集合与栈读集合。
P2 主会话主张（卡A未明确列出）：构造体在 call 0x5c5a30 / 0x53ecb0 / 0x477be0 / 0x5c5a80 之后把 [esi] 覆盖为外部 vt 0x7ee370 / 0x7e4e78 / 0x7e4e78 / 0x7ee350，且 [esi+0x14]=0xa、[esi+0x10]=0 在覆盖后写入。请复算这 12 条写及地址。
P3 卡B主张：工厂 0x5d82b0 首个 ret 前 20 条指令，唯一 push 立即数 0x344，调用 0x7c8e17 与 0x5c1470，全 insn.tsv 中 0x344 作为 push/mov 立即数仅此一处；直接 call 0x5d82b0 零命中，直接 call 0x5c1470 仅 0x5d82e1。请复算。
P4 争议主张，必须独立裁决：卡B称 +0x324 起始有 8 元素、跨步 0x18 的数组（元素首址 0x324..0x3cc，末元素结束 0x3e4，越界 0x344 达 160 字节）。主会话称 +0x324 只有单独一次 call 0x5c5a80 与一次 vt 覆盖（0x5c1530），其后 0x5c1540 直接写 [edi]=0x7ee27c，没有 dec ebp/jne 循环；字段 [edi+0x328]/[edi+0x334]/[edi+0x33c]/byte[edi+0x340] 与 0x18 大小单向量相容，末字节 0x343 未越界。请从 0x5c1521 到 0x5c1546 逐指令复算并选边。
P5 主会话主张：0xc4 循环步长 0xc 八元素末元素起点 0x118、结束 0x124；0x1a4 循环步长 0x18 八元素末元素起点 0x24c、结束 0x264；0x264 循环步长 0x18 八元素末元素起点 0x30c、结束 0x324；三者在 0x344 内。请复算循环边界指令地址与八个偏移。
P6 卡A主张：0x5c5a30 的直接调用者 2 个（0x5c14a0、0x69bd77），0x5c5a80 仅 1 个（0x5c152b），0x53ecb0 64 个，0x477be0 88 个。请复算直接 E8 call 计数。
P7 两卡 SELFTEST PASS 是否属实：分别重跑 _r295c/a/cardA.py 与 _r295c/b/cardB.py（只读运行，产物由你重定向到 _r295c/audit/ 下），核对 stdout 末尾 SELFTEST 行与输出 sha256 是否与报告一致；若脚本改动了其他文件立即停止。
P8 反引号/CR 纪律：上述四个产物文件全文反引号数是否为 0、CR 数是否为 0。

## 交付
一条命令（可含多个 python 语句）输出 _r295c/audit/audit.txt：P1..P8 每条 PASS/REFUTED、实测数字、与你意见不同的理由、以及复算脚本自身 sha256。禁止逐条命令磨预算，一次输出全部。结论必须由数字支撑，不得采信卡片自述。
