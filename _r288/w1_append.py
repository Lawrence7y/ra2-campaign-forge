#!/usr/bin/env python3
# R288 four-ledger append with exclusive-backup assert + CR invariant + readback verification.
import os, hashlib, sys
base = '/home/t628/projects/ra2-campaign-forge'
PRE = {
 'lead/next_re_20261117_r14/R14_COMMON.md': ('ac7673f9ab005da0', 1081, 19591),
 'lead/next_re_20261117_r14/STATUS_BOARD.md': ('57f8b988d712b483', 0, 214),
 'lead/LEAD_LOCK': ('7c4de1965538765a', 137, 11737),
 'lead/GOAL_THREE_TARGETS_20261018.md': ('1eaa0f7d57b915f1', 337, 51658),
}
R14 = '''
## 2.337
**R288 · 侧栏网格锚点 rec+0x20/+0x24 的语义裁定：四记录共享同一锚点（分支 A 由显示矩形派生量加常数构成），记录内不复存累加量，每个下标方向的位移由消费者侧独立全局给出 —— 并订正本轮主会话两处错误（[0x886f9c] 漏 [0x7f5bfc]=0x20 附加项；填充通路「行项恒 0」推论被否证）**

- **A · 开局问题与判据.** R282 遗留「rec+0x20 / rec+0x24 是屏幕原点还是格子步进累加基」，R282 跨家族审计判 UNDETERMINED。本轮事先写定三条判别观察：① 若为共享锚点，写入侧必须与记录序号无关且由更外层派生量加常数构成；② 若为逐记录累加基，写入侧必须出现「基址 + 步长 × r」，或存在把 rec_r 与 rec_{r-1} 该字段相减的消费端；③ 若步长不在记录里，则每个下标方向的位移必须来自消费者侧独立全局，且这些全局写在记录循环之外。三条全部可机械核验。
- **B · 显示矩形全局与其唯一运行期写者.** 0x886fa0 / 0x886fa4 / 0x886fa8 / 0x886fac 的初值分别为 0 / 0 / 0x280 / 0x190（0x40da2c `a3a06f8800` / 0x40da31 / 0x40da22 `c705a86f880080020000` / 0x40da36 `c705ac6f880090010000`，同块 0x40da20 `33c0` xor eax,eax）。运行期唯一写者 0x4a8960：0x4a896a..0x4a8977 从入参四元组压栈 → 0x4a8979 push 0x820108（格式串实测为 Set_View_Dimensions(%d,%d,%d,%d)）→ 0x4a897e call 0x4068e0 → 0x4a8987 / 0x4a8990 / 0x4a8999 / 0x4a89a1 四存。调用者 0x5610ec 与 0x67e7f9。
- **C · 0x6a5130 的三条走向与入参.** 入参是单字节（0x6a5130 `8a442404`），三个调用点各给不同值：0x6a5326（0x6a5321 `33db` + 0x6a5325 `53` = arg 0）、0x6abd42（0x6abd3e `6a00` = arg 0）、0x6a554b（0x6a5547 `6a01` = arg 1）。分支 A：arg==0 且 [0xa8eb7c]≠0（0x6a513d / 0x6a5142 / 0x6a5144 je 0x6a51de）；分支 B：arg≠0（0x6a513b `7558` jne 0x6a5195）；第三条：arg==0 且 [0xa8eb7c]==0 时全局保持旧值。
- **D · 两条派生等式（必须按分支限定）.** 分支 A：[0x886f90] = 矩形.x + 矩形.w（0x6a514a `a1a06f8800` / 0x6a514f `8b0da86f8800` / 0x6a5165 `8d1c01` lea ebx,[ecx+eax] / 0x6a5181 `891d906f8800`）；[0x886f9c] = 矩形.y + [0x7f5bfc] + 矩形.h − 0x9e（0x6a5168 / 0x6a516d `8b0dfc5b7f00` / 0x6a517f `03c8` / 0x6a5179 / 0x6a5187 `8d841162ffffff` lea eax,[ecx+edx-0x9e] / 0x6a518e）；[0x886f98] = [0x7f5bf8] = 0xa8（0x6a5155 / 0x6a5173）。分支 B：经 0x6a5199 call 0x72ad90 取屏幕度量四元组，ebx = ret[0] + ret[8]（0x6a51a0 / 0x6a51a5 / 0x6a51ab `8d1c02`），其中 ret[8] = 屏宽 − 0xa8（0x72adc0 `81eaa8000000`）、ret[0xc] = 屏高 − 0x20（0x72adc6 `83ee20`）、ret[0] = 0 或 0xa8（0x72adb9 `b9a8000000`）⇒ 只有窗口化时 ret[0] + ret[8] == 屏宽。两支公式不同：同分辨率全屏下分支 A 得 0x280、分支 B 得 0x278。[0x886f94] 两支都是字面 0x9e（0x6a515b / 0x6a51c6）。
- **E · 两个锚点全局的常量链.** 0xb0b4f4 全 .text 唯一写者 0x6a5293 `890df4b4b000`，右值 0x6a5284 `8d4b16` lea ecx,[ebx+0x16]，写指令本身无条件（0x6a5291 test 在写之后）；ebx 在三条路径上都等于 [0x886f90]（0x6a5181 / 0x6a51c0 存、0x6a51e3 重载）⇒ 锚点 x = [0x886f90] + 0x16。0xb0b4f8 写者 0x6a50d6 与 0x6a5118，两支分别 8+0x1f+0x1e 与 7+0x20+0x1e，均 = +0x45 ⇒ 锚点 y = [0x886f94] + 0x45 = 0xe3。默认矩形下锚点 = (0x296, 0xe3) = (662, 227)。
- **F · 四记录同值性（判据 ① 成立）.** 记录循环 0x6a54f1 `33ed` / 0x6a54f5 `8db768150000` lea esi,[edi+0x1568] / 0x6a54fb 读 [0xb0b4f4] / 0x6a5502 `894efc` 写 [esi-4]（= rec+0x20）/ 0x6a5505 读 [0xb0b4f8] / 0x6a550e `8916` 写 [esi]（= rec+0x24）/ 0x6a5531 `45` / 0x6a5532 `81c6940f0000` / 0x6a5538 `83fd04` / 0x6a553b `7cbe`。循环体 0x6a54f1..0x6a553b 实测共 23 条指令，绝对地址写站点 0 个，只读 0xb0b4f4 / 0xb0b4f8 / 0xb0b504 三个全局 ⇒ 四条记录拿到的 +0x20/+0x24 必然完全相同。
- **G · 每记录的唯一差异是行号（判据 ② 的反证）.** 循环体里 +0x28 与 +0x2c 被清零（0x6a5519 `891a` 用 0x6a54f3 的 ebx=0；0x6a551b `894a04`），+0x30 = 0x3c（0x6a551e `b93c000000` / 0x6a5523），+0x34 = [0xb0b504]（0x6a5510 / 0x6a5529）；rec+0x38 由 0x6a8224 `894138` 从入参写，入参是 0x6a5501 `55` push 的循环计数器 ebp（0..3）。全 .text 中把 0xb0b4f4 / 0xb0b4f8 作 sub/cmp 者只有 0x6a6644 `2b15f8b4b000`（行数上界 [0x886f9c] − [0xb0b4f8]，与 0x6a8258 同型），不存在把两条记录的 +0x20 相减的指令；锚点数组 0x880d4c / 0x880d50 全 .text 各 1 个读者（0x6a82c0 / 0x6a82e7）且 0 个写者。
- **H · 步长在消费者侧（判据 ③ 成立）.** 横间距 0xb0b4fc = 0x3f（0x6a50b9）/ 0x40（0x6a511d），纵间距 0xb0b500 = 0x32（0x6a51f5 唯一写者），二者都在记录循环之外。消费者 A 填充 0x6a8220：elem+0xc = *(rec+0x20) + 0xb0b4fc·col（0x6a82b7 / 0x6a82bd `0fafee` / 0x6a82c0 `8b14954c0d8800` / 0x6a82c7 / 0x6a82c9），elem+0x10 = *(rec+0x24) + 0xb0b500·row + 1（0x6a82dc / 0x6a82e2 `0faf6c2414` / 0x6a82e7 / 0x6a82f3 `8d542a01` / 0x6a82fa）。消费者 B 布局 0x6abf6e..0x6abfac：x = [0xb0b4f4] + [0xb0b4fc]·edi（0x6abf82 / 0x6abf88 / 0x6abf8c / 0x6abf91），y = [0xb0b4f8] + 1 + [0xb0b500]·ebp（0x6abf6e / 0x6abf73 / 0x6abf79 / 0x6abf7e），内层恒 2（0x6abfa4 `83ff02`）、步长 0x38（0x6abfa1）。
- **I · 行计数器订正（否证本轮首版推论）.** 0x6a8271 `8944240c` 写 [esp+0xc]（此刻 2 push 在栈 ⇒ 地址 E+4）与 0x6a82e2 读 [esp+0x14]（此刻 4 push 在栈 ⇒ 同一地址 E+4）是同一参数槽；0x6a8325..0x6a8328 四个 pop 后 0x6a8329 `c20400` 自清参数，进一步确认 E+4 即调用方 0x6a5501 push 的槽。该槽并非恒 0：0x6a8314 `8b442414` 重载 → 0x6a8318 `40` inc → 0x6a8319 `3bc3` cmp eax,ebx → 0x6a831b `89442414` 回写 → 0x6a831f `0f8c5affffff` jl 0x6a827f，故填充逐行推进，行项从 0 增至 N−1。0x6a8271 只是把初值重复置 0（调用方 0x6a5501 已压 0），冗余但一致。
- **J · 可见行数两支与边界.** N = (界 − 0x4c − e) / 50，0x4c = 0x45 + 7，e = 0x1a / 0x12。分支 A 界 0x112 得 N = 3（几何上限恰 3，第 4 行末端 425 > 400）；分支 B 界 0xf2 得 N = 2（几何上限 3，因两界仅差 0x20 < 一行 0x32 而整数截断低一行）。故 N 不是溢出检测，而是除法截断结果。
- **K · 结论与边界.** 静态证据支持「锚点 = 四记录共享的同一值，由分支 A 时刻的矩形派生量加常数构成；记录内不复存累加量；位移由消费者侧全局给出」⇒ R282 审计的「原点 vs 累加基」取「原点（共享锚点）」一支，累加支被反证。边界三条：① 等式必须按分支限定（分支 A 用矩形、分支 B 用屏幕度量，同分辨率全屏下相差 8）；② 0x886f90 / 0x886f9c 是条件派生量（第三条路径保持旧值），且 0x886f9c 含 [0x7f5bfc] = 0x20 附加项，0x886f98 是 0xa8 而非矩形.x；③ 锚点的绝对坐标基准仍需客户区原点（运行期量），故表述为「侧栏客户区锚点」，不再写「屏幕原点」。
- **L · 否证（含本轮主会话自身错误 2 条）.** ① 主会话首版 EVIDENCE 把 [0x886f9c] 写成「矩形.y + 矩形.h − 0x9e = 0xf2」，漏掉 [0x7f5bfc] = 0x20；分支 A 正确值 0x112，0xf2 只是分支 B 的巧合（0x20 与 ret[0xc] 的 −0x20 相消）。② 主会话首版判「填充行项恒 0 / 只走第 0 行」，被 0x6a8314..0x6a831f 递增回跳否证。③ 卡 B 卡面称 18 个全局而实列 15 个（0xb0b4dc..0xb0b514 步长 4），执行员已在报告中注明并按 15 个实测。④ 卡 A 补充订正：0x6a5243 存的是 50·floor(base/50)（0x6a5228 magic 0x51eb851f + 0x6a522f sar edx,4 + 0x6a5239/0x6a523c lea ×2 + 0x6a523f shl 1），不是朴素的 50·商。⑤ 审计首轮把 P1 等式判为「横向派生量角色成立、等式不成立」，复算采纳并降级为分支限定式。
- **M · 复算入口.** `_r288/m01_origin_sem.py` 55 项、`m02_layout.py` 39 项、`m03_consumers.py` 24 项、`m04_gate.py` 7 项、`m05_audit_recheck.py` 39 项，合计 **164 项全 PASS / FAIL 0**（SHA256 依次 f64c9444f7c4e7d6 / a02f91f823476103 / f88db06ce61d1915 / 1a15e697f4b9e24f / 1dad09ff2c36a137）。全部复用 `_r281_lead/insn.tsv`（1392706 行），未重扫全段 .text、未对 .text 开 detail。
- **N · 子代理.** #985 work/cn:hy4flash-free / exec / 卡 R288-A-METRICS（80 轮配额）实测 **13 轮 / 2.53 min**，交付 `_r288/cardA.py`+`cardA.txt`（18 全局 W/R/O 普查 + 0x6a5130 三 ret 定界 + 24 个写站点右值，667 行）。#986 同模型 / exec / 卡 R288-B-ORIGIN（80 轮配额）实测 **14 轮 / 3.77 min**，交付 `_r288/cardB.py`+`cardB.txt`（304 行，常量链反推 + 四记录同值性 + 三段全镜像扫描 + 正反控）。#987 work/cn:deepseek-v4.1-flash / audit / 卡 R288-C-AUDIT（50 轮配额）交付 `_r288/audit/auditC.py`+`auditC.txt`（70 PASS / 0 FAIL，判决 P1 PARTIAL-DOWNGRADE / P2 CONFIRMED / P3 CONFIRMED 含两点修正）。并发峰值 2 ≤ MAX_SUBAGENTS=4（harness-mem-budget 实测 4，re-tool cap 3，取小者 3）。
- **O · 未取得.** ① 锚点的绝对坐标基准（客户区原点，运行期量）；② 0xa8eb7c / 0xa8ed6b 两个显示模式全局的写入站点与语义（本轮只用到读数）；③ 元素 +0x28/+0x34/+0x1c 的业务名；④ push 0xf0 / 0xf1 在 CCToolTip 内部消费端；⑤ rec+0x38 值域 0..3 与「4 玩家槽」的业务对应。
'''
LEDGER = '''
## §1390
**R288 · 侧栏网格锚点 rec+0x20/+0x24 裁定为「四记录共享锚点」（分支 A = 显示矩形派生量加常数；分支 B = 屏幕度量；第三条路径保持旧值）+ 步长在消费者侧全局 + 填充行计数器被确认为递增（否证「恒 0」）+ 本轮主会话两处错误订正**

- **A · 证明结构.** 三条事先写定的判别观察：① 共享锚点 ⇒ 写入侧与记录序号无关且由外层派生量加常数构成；② 累加基 ⇒ 出现「基址 + 步长 × r」或 rec_r 与 rec_{r-1} 相减；③ 步长不在记录 ⇒ 位移来自消费者侧独立全局且写在记录循环之外。三条各由独立脚本核验，合计 164 项 PASS / 0 FAIL。
- **B · 矩形全局.** 0x886fa0 / a4 / a8 / ac 初值 0 / 0 / 0x280 / 0x190（0x40da2c / 0x40da31 / 0x40da22 / 0x40da36），运行期唯一写者 0x4a8960（0x4a8987 / 0x4a8990 / 0x4a8999 / 0x4a89a1），其格式串 0x820108 = Set_View_Dimensions(%d,%d,%d,%d)，调用者 0x5610ec / 0x67e7f9。
- **C · 0x6a5130 三走向.** 单字节入参，三个调用点：0x6a5326 arg=0、0x6abd42 arg=0、0x6a554b arg=1；分支 A（arg=0 且 [0xa8eb7c]≠0）、分支 B（arg≠0，0x6a513b jne 0x6a5195）、第三条（arg=0 且 [0xa8eb7c]==0 → 0x6a5144 je 0x6a51de 保持旧值）。
- **D · 两分支等式不同.** 分支 A：[0x886f90] = 矩形.x + 矩形.w（0x6a514a / 0x6a514f / 0x6a5165 / 0x6a5181）；[0x886f9c] = 矩形.y + [0x7f5bfc] + 矩形.h − 0x9e（0x6a5168 / 0x6a516d / 0x6a517f / 0x6a5179 / 0x6a5187 / 0x6a518e）；[0x886f98] = [0x7f5bf8] = 0xa8。分支 B：0x6a5199 call 0x72ad90 取四元组，ebx = ret[0] + ret[8]（ret[8] = 屏宽 − 0xa8 @0x72adc0；ret[0xc] = 屏高 − 0x20 @0x72adc6；ret[0] = 0 或 0xa8 @0x72adb9）。全屏同分辨率下 A 得 0x280、B 得 0x278。0x886f94 两支均 0x9e。
- **E · 锚点常量链.** 0xb0b4f4 唯一写者 0x6a5293，右值 0x6a5284 lea ecx,[ebx+0x16]，写无条件；ebx 三路径均 = [0x886f90] ⇒ 锚点 x = [0x886f90] + 0x16。0xb0b4f8 写者 0x6a50d6 / 0x6a5118，两支 8+0x1f+0x1e 与 7+0x20+0x1e 均 +0x45 ⇒ 锚点 y = 0xe3。默认矩形下 (0x296, 0xe3)。
- **F · 同值性与差异项.** 循环 0x6a54f1..0x6a553b 实测 23 条指令、0 个绝对地址写站点、只读 0xb0b4f4 / 0xb0b4f8 / 0xb0b504 ⇒ 四记录同值；差异只有 rec+0x38 行号（0x6a8224 从 0x6a5501 push 的 ebp 写）与 +0x28/+0x2c 清零；+0x30 = 0x3c、+0x34 = [0xb0b504] 四记录相同。全 .text 无指令把两条记录的 +0x20 相减；以 sub 消费 0xb0b4f8 的只有 0x6a6644（行数上界，与 0x6a8258 同型）。
- **G · 消费者侧步长.** 0xb0b4fc = 0x3f / 0x40（0x6a50b9 / 0x6a511d）、0xb0b500 = 0x32（0x6a51f5），均在循环之外。填充 0x6a8220：elem+0xc = *(rec+0x20) + 0xb0b4fc·col（0x6a82b7 / 0x6a82bd / 0x6a82c0 / 0x6a82c7 / 0x6a82c9），elem+0x10 = *(rec+0x24) + 0xb0b500·row + 1（0x6a82dc / 0x6a82e2 / 0x6a82e7 / 0x6a82f3 / 0x6a82fa）。布局 0x6abf6e..0x6abfac：x = [0xb0b4f4] + [0xb0b4fc]·col、y = [0xb0b4f8] + 1 + [0xb0b500]·row，内层恒 2（0x6abfa4）、步长 0x38（0x6abfa1）。
- **H · 行计数器订正.** 0x6a8271 写 [esp+0xc]（2 push 在栈 ⇒ E+4）与 0x6a82e2 读 [esp+0x14]（4 push 在栈 ⇒ E+4）同槽，且 0x6a8325..0x6a8328 四 pop + 0x6a8329 ret 4 自清参数确认 E+4 即 0x6a5501 push 的槽。该槽由 0x6a8314 重载 / 0x6a8318 inc / 0x6a8319 cmp ebx / 0x6a831b 回写 / 0x6a831f jl 0x6a827f 递增 ⇒ 填充逐行推进，「行项恒 0」推论作废。
- **I · 行数两支.** N = (界 − 0x4c − e)/50，0x4c = 0x45+7，e = 0x1a/0x12。分支 A 界 0x112 ⇒ N = 3（即几何上限）；分支 B 界 0xf2 ⇒ N = 2（几何上限 3，两界仅差 0x20 < 一行 0x32，整数截断低一行）。
- **J · 否证（含主会话自身 2 条）.** ① [0x886f9c] 首版漏 [0x7f5bfc] = 0x20 附加项（0xf2 是分支 B 的巧合值，分支 A 为 0x112）；② 「填充行项恒 0」被否证；③ 卡 B 卡面 18 与实列 15 不符（执行员注明并按 15 实测）；④ 0x6a5243 存的是 50·floor(base/50) 而非朴素整除；⑤ 审计 P1 判「等式不成立」但「横向派生量角色成立」，复算采纳降级为分支限定式。
- **K · 复算与子代理.** `_r288/m01_origin_sem.py` 55 项（f64c9444f7c4e7d6）、`m02_layout.py` 39 项（a02f91f823476103）、`m03_consumers.py` 24 项（f88db06ce61d1915）、`m04_gate.py` 7 项（1a15e697f4b9e24f）、`m05_audit_recheck.py` 39 项（1dad09ff2c36a137），合计 164 项 PASS / 0 FAIL。子代理 #985 hy4flash-free exec 13 轮 2.53 min（cardA 667 行）、#986 同模型 exec 14 轮 3.77 min（cardB 304 行）、#987 deepseek-v4.1-flash audit 70 PASS / 0 FAIL（P1 PARTIAL / P2 CONFIRMED / P3 CONFIRMED）。并发峰值 2 ≤ MAX_SUBAGENTS=4。
- **L · 未取得.** ① 锚点绝对坐标基准（客户区原点，运行期量）；② 0xa8eb7c / 0xa8ed6b 的写入站点与语义；③ 元素 +0x28/+0x34/+0x1c 业务名；④ push 0xf0/0xf1 在 CCToolTip 内部消费端；⑤ rec+0x38 与 4 玩家槽的对应。
'''
LOCK = '''
## RU · R288 侧栏网格锚点 rec+0x20/+0x24 = 四记录共享锚点（分支 A 矩形派生 + 常数；分支 B 屏幕度量；第三条路径保持旧值）+ 步长归消费者侧 + 填充行计数器递增（否证「恒 0」）+ 两处主会话错误订正

**A · 判据.** ① 共享锚点 ⇒ 写入侧与记录序号无关；② 累加基 ⇒ 出现步长 × r 或跨记录相减；③ 步长不在记录 ⇒ 位移来自消费者侧全局且写在循环外。三条各由独立脚本核验。

**B · 矩形全局.** 0x886fa0/a4/a8/ac 初值 0/0/0x280/0x190（0x40da2c / 0x40da31 / 0x40da22 / 0x40da36）；运行期唯一写者 0x4a8960（0x4a8987 / 0x4a8990 / 0x4a8999 / 0x4a89a1），格式串 0x820108 = Set_View_Dimensions(%d,%d,%d,%d)；调用者 0x5610ec / 0x67e7f9。

**C · 0x6a5130 三走向.** 单字节入参；0x6a5326 arg=0、0x6abd42 arg=0、0x6a554b arg=1；分支 A（arg=0 且 [0xa8eb7c]≠0）、分支 B（arg≠0，0x6a513b jne 0x6a5195）、第三条（0x6a5144 je 0x6a51de 保持旧值）。

**D · 两分支等式不同.** 分支 A：[0x886f90] = 矩形.x + 矩形.w；[0x886f9c] = 矩形.y + [0x7f5bfc] + 矩形.h − 0x9e；[0x886f98] = [0x7f5bf8] = 0xa8。分支 B：0x6a5199 call 0x72ad90，ebx = ret[0] + ret[8]（ret[8] = 屏宽 − 0xa8 @0x72adc0、ret[0xc] = 屏高 − 0x20 @0x72adc6、ret[0] = 0 或 0xa8 @0x72adb9）。全屏同分辨率 A 得 0x280、B 得 0x278。0x886f94 两支均 0x9e。

**E · 锚点常量链.** 0xb0b4f4 唯一写者 0x6a5293，右值 0x6a5284 lea ecx,[ebx+0x16]，写无条件，ebx 三路径 = [0x886f90] ⇒ x = [0x886f90] + 0x16。0xb0b4f8 写者 0x6a50d6 / 0x6a5118，两支 8+0x1f+0x1e 与 7+0x20+0x1e 均 +0x45 ⇒ y = 0xe3。默认矩形下锚点 (0x296, 0xe3)。

**F · 同值性.** 循环 0x6a54f1..0x6a553b 实测 23 条指令、0 绝对写站点、只读 0xb0b4f4 / 0xb0b4f8 / 0xb0b504 ⇒ 四记录同值；差异只有 rec+0x38 行号与 +0x28/+0x2c 清零，+0x30 = 0x3c、+0x34 = [0xb0b504] 四记录相同。全 .text 无跨记录 +0x20 相减；sub 消费 0xb0b4f8 者仅 0x6a6644（行数上界，与 0x6a8258 同型）。

**G · 消费者侧步长.** 0xb0b4fc = 0x3f / 0x40、0xb0b500 = 0x32，均在循环外。填充：elem+0xc = *(rec+0x20) + 0xb0b4fc·col、elem+0x10 = *(rec+0x24) + 0xb0b500·row + 1。布局：x = [0xb0b4f4] + [0xb0b4fc]·col、y = [0xb0b4f8] + 1 + [0xb0b500]·row，内层恒 2、步长 0x38。

**H · 行计数器订正.** 0x6a8271（2 push 在栈 ⇒ E+4）与 0x6a82e2（4 push 在栈 ⇒ E+4）同槽；四 pop + ret 4 自清参数确认即 0x6a5501 push 的槽。该槽经 0x6a8314 重载 / 0x6a8318 inc / 0x6a8319 cmp ebx / 0x6a831b 回写 / 0x6a831f jl 0x6a827f 递增 ⇒ 填充逐行推进，「行项恒 0」作废。

**I · 行数两支.** N = (界 − 0x4c − e)/50，0x4c = 0x45+7；分支 A 界 0x112 ⇒ N=3（几何上限）；分支 B 界 0xf2 ⇒ N=2（上限 3，两界差 0x20 < 一行 0x32，截断低一行）。

**J · 否证（含主会话自身 2 条）.** ① [0x886f9c] 首版漏 [0x7f5bfc]=0x20，0xf2 是分支 B 巧合值，分支 A 为 0x112；② 「填充行项恒 0」被否证；③ 卡 B 卡面 18 与实列 15 不符；④ 0x6a5243 存 50·floor(base/50) 而非朴素整除；⑤ 审计 P1 判「等式不成立、角色成立」，复算采纳为分支限定式。

**K · 复算与子代理.** m01 55 项（f64c9444f7c4e7d6）/ m02 39 项（a02f91f823476103）/ m03 24 项（f88db06ce61d1915）/ m04 7 项（1a15e697f4b9e24f）/ m05 39 项（1dad09ff2c36a137），合计 164 项 PASS / FAIL 0。#985 hy4flash-free exec 13 轮 2.53 min；#986 同模型 exec 14 轮 3.77 min；#987 deepseek-v4.1-flash audit 70 PASS / 0 FAIL。并发峰值 2 ≤ MAX_SUBAGENTS=4。

**L · 未取得.** ① 锚点绝对坐标基准（客户区原点，运行期量）；② 0xa8eb7c / 0xa8ed6b 写入点与语义；③ 元素 +0x28/+0x34/+0x1c 业务名；④ push 0xf0/0xf1 在 CCToolTip 内部消费端；⑤ rec+0x38 与 4 玩家槽的对应。
'''
BOARD = '''
## R288（2026-12-01）· 侧栏网格锚点 rec+0x20/+0x24 裁定为四记录共享锚点（分支 A = 矩形派生 + 常数；分支 B = 屏幕度量；第三条路径保持旧值）+ 步长归消费者侧全局 + 填充行计数器递增（否证「行项恒 0」）+ 主会话两处错误订正
- 基准状态：R14_COMMON §2.336 (CR=1081) | 台账 §1389 (CR=337) | LEAD_LOCK RT (CR=137) | 看板 (CR=0) | 归档 CR=2952
- 开局问题：R282 遗留「rec+0x20 / rec+0x24 是屏幕原点还是格子步进累加基」，R282 审计判 UNDETERMINED。判别观察：① 共享锚点则写入侧与记录序号无关；② 累加基则出现步长 × r 或跨记录相减；③ 步长不在记录则位移来自消费者侧全局且写在循环外。三条全可机械核验，全部成立
- 矩形全局：0x886fa0/a4/a8/ac 初值 0/0/0x280/0x190（0x40da2c / 0x40da31 / 0x40da22 / 0x40da36）；运行期唯一写者 0x4a8960（0x4a8987 / 0x4a8990 / 0x4a8999 / 0x4a89a1），格式串 0x820108 实测为 Set_View_Dimensions(%d,%d,%d,%d)；调用者 0x5610ec / 0x67e7f9
- 0x6a5130 三走向：单字节入参，0x6a5326 arg=0、0x6abd42 arg=0、0x6a554b arg=1；分支 A（arg=0 且 [0xa8eb7c]≠0，0x6a5144 je 0x6a51de 为第三条保持旧值路径）、分支 B（arg≠0，0x6a513b jne 0x6a5195）
- 两分支等式不同：分支 A [0x886f90] = 矩形.x + 矩形.w（0x6a514a / 0x6a514f / 0x6a5165 / 0x6a5181）、[0x886f9c] = 矩形.y + [0x7f5bfc] + 矩形.h − 0x9e（0x6a5168 / 0x6a516d / 0x6a517f / 0x6a5179 / 0x6a5187 / 0x6a518e）、[0x886f98] = 0xa8；分支 B 经 0x6a5199 call 0x72ad90，ebx = ret[0] + ret[8]（ret[8] = 屏宽 − 0xa8 @0x72adc0、ret[0xc] = 屏高 − 0x20 @0x72adc6、ret[0] = 0 或 0xa8 @0x72adb9）⇒ 全屏同分辨率 A 得 0x280、B 得 0x278；[0x886f94] 两支均 0x9e
- 锚点常量链：0xb0b4f4 唯一写者 0x6a5293，右值 0x6a5284 lea ecx,[ebx+0x16]，写无条件且 ebx 三路径 = [0x886f90] ⇒ x = [0x886f90]+0x16；0xb0b4f8 写者 0x6a50d6 / 0x6a5118，两支 8+0x1f+0x1e 与 7+0x20+0x1e 均 +0x45 ⇒ y = 0xe3；默认矩形下锚点 (0x296, 0xe3)
- 同值性：循环 0x6a54f1..0x6a553b 实测 23 条指令、0 个绝对写站点、只读 0xb0b4f4 / 0xb0b4f8 / 0xb0b504 ⇒ 四记录同值；记录内差异只有 rec+0x38 行号与 +0x28/+0x2c 清零，+0x30 = 0x3c、+0x34 = [0xb0b504] 四记录相同；全 .text 无跨记录 +0x20 相减，sub 消费 0xb0b4f8 者仅 0x6a6644（行数上界，与 0x6a8258 同型）
- 步长在消费者侧：0xb0b4fc = 0x3f / 0x40（0x6a50b9 / 0x6a511d）、0xb0b500 = 0x32（0x6a51f5），均在循环外；填充 elem+0xc = *(rec+0x20) + 0xb0b4fc·col、elem+0x10 = *(rec+0x24) + 0xb0b500·row + 1；布局 x = [0xb0b4f4] + [0xb0b4fc]·col、y = [0xb0b4f8] + 1 + [0xb0b500]·row（内层恒 2 @0x6abfa4、步长 0x38 @0x6abfa1）
- 行计数器订正：0x6a8271（2 push 在栈 ⇒ E+4）与 0x6a82e2（4 push 在栈 ⇒ E+4）同槽，四 pop + ret 4 自清参数确认即 0x6a5501 push 的槽；该槽经 0x6a8314 重载 / 0x6a8318 inc / 0x6a8319 cmp ebx / 0x6a831b 回写 / 0x6a831f jl 0x6a827f 递增 ⇒ 填充逐行推进
- 行数两支：N = (界 − 0x4c − e)/50，0x4c = 0x45+7；分支 A 界 0x112 ⇒ N=3（即几何上限，第 4 行末端 425 > 400）；分支 B 界 0xf2 ⇒ N=2（几何上限 3，两界仅差 0x20 < 一行 0x32，整数截断低一行）
- 否证 5 条：主会话首版 [0x886f9c] 漏 [0x7f5bfc]=0x20 附加项（0xf2 只是分支 B 的 0x20 与 ret[0xc] 的 −0x20 相消巧合，分支 A 为 0x112）；主会话首版「填充行项恒 0 / 只走第 0 行」被递增回跳否证；卡 B 卡面称 18 个全局而实列 15 个（执行员已注明并按 15 实测）；0x6a5243 存 50·floor(base/50) 而非朴素整除；审计 P1 判「横向派生量角色成立、等式不成立」，复算采纳降级为分支限定式
- 复算：`_r288/m01_origin_sem.py` 55 项（f64c9444f7c4e7d6）、`m02_layout.py` 39 项（a02f91f823476103）、`m03_consumers.py` 24 项（f88db06ce61d1915）、`m04_gate.py` 7 项（1a15e697f4b9e24f）、`m05_audit_recheck.py` 39 项（1dad09ff2c36a137），合计 **164 项全 PASS / FAIL 0**；全部复用 `_r281_lead/insn.tsv`，未重扫全段、未对 .text 开 detail
- 子代理：#985 hy4flash-free/exec 卡 R288-A-METRICS（80 轮配额）实测 **13 轮 / 2.53 min**，交付 `_r288/cardA.py`+`cardA.txt`（18 全局 W/R/O + 0x6a5130 三 ret 定界 + 24 写站点右值，667 行）；#986 同模型/exec 卡 R288-B-ORIGIN（80 轮配额）实测 **14 轮 / 3.77 min**，交付 `_r288/cardB.py`+`cardB.txt`（304 行）；#987 deepseek-v4.1-flash/audit 卡 R288-C-AUDIT（50 轮配额）交付 `_r288/audit/auditC.py`+`auditC.txt`（70 PASS / 0 FAIL，P1 PARTIAL-DOWNGRADE / P2 CONFIRMED / P3 CONFIRMED 含两点修正）；并发峰值 2 ≤ MAX_SUBAGENTS=4
- 门禁现态：`check_disc` exit 0（31 项 live check、C19 pointer 376295ff/521557、C20 三路一致、C16 324 节全钉 unpinned 0）；本轮未改动门禁，五项 CR 1081 / 337 / 137 / 0 / 2952 全在位
- 未取得：① 锚点的绝对坐标基准（客户区原点，运行期量）；② 0xa8eb7c / 0xa8ed6b 的写入站点与语义；③ 元素 +0x28/+0x34/+0x1c 业务名；④ push 0xf0/0xf1 在 CCToolTip 内部消费端；⑤ rec+0x38 与 4 玩家槽的对应
- 下轮待办：R289 继续 gamemd.exe 静态本体取证：(1)【最高优先】0xa8eb7c / 0xa8ed6b 两个显示模式全局的写入站点与语义（本轮只用到读数，它们决定三条路径的选择）；(2) 0x72ad90 的四元组在 0xa8eb84 / 0xa8eb88 之外的输入量（屏幕/客户区分辨率来源）与 0x7f5bf8/0x7f5bfc 的 .rdata 常量族边界；(3) 元素 +0x28/+0x34 与 +0x1c 选中位的消费端（经 vtable 槽 31 = 0x6aad00 与槽 28/29 = 0x6ab990/0x6ab9e0 的路径）；(4) push 0xf0/0xf1 在 CCToolTip 内部消费端；(5) 次优先门禁：C11 永不 FAIL id 现态复测、C7 三死分支找自然真实行。禁投项与元审计红线不变
'''
TEXT = {'lead/next_re_20261117_r14/R14_COMMON.md': (R14, 1081, 19591),
        'lead/next_re_20261117_r14/STATUS_BOARD.md': (BOARD, 0, 214),
        'lead/LEAD_LOCK': (LOCK, 137, 11737),
        'lead/GOAL_THREE_TARGETS_20261018.md': (LEDGER, 337, 51658)}
ok = True
for rel, (body, cr_exp, lf_exp) in TEXT.items():
    p = os.path.join(base, rel)
    b = open(p, 'rb').read()
    sha = hashlib.sha256(b).hexdigest()[:16]
    assert sha == PRE[rel][0], (rel, sha)
    assert b.count(b'\r') == cr_exp, (rel, 'cr')
    assert b.count(b'\n') == lf_exp, (rel, 'lf')
    if b'\r' in body.encode() or '\r' in body:
        print('ABORT: body has CR', rel); ok = False; break
    nb = b + body.encode()
    if not b.endswith(b'\n'):
        nb = b + b'\n' + body.encode()
    open(p, 'wb').write(nb)
    rb = open(p, 'rb').read()
    print('%-52s CR %d -> %d (expect %d) LF %d -> %d bytes %d -> %d' %
          (rel, b.count(b'\r'), rb.count(b'\r'), cr_exp, b.count(b'\n'), rb.count(b'\n'),
           len(b), len(rb)))
    if rb.count(b'\r') != cr_exp:
        print('  !! CR drift'); ok = False
print('ALL OK' if ok else 'PROBLEM')
