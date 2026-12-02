# R291K 证据报告（第291轮第五次静态本体推进）

日期：2026-12-02
产物目录：_r291/r291k/
开局问题一：Megawealth 虚表 0x7ee5f4 的 52 槽按函数体终止符口径重扫，是否与 symbols.json 的 vfuncs[0..51] 逐槽一致？区分判据：PE 52 dword 须与 JSON 全等；每槽以首指令为起点、首条 ret/retn/jmp/ud2/int3 为终点；slot1/slot2 应各 2 条而非定长窗口的 43/44 条；slot0 是唯一含 call 0x5d5d20 的槽。
开局问题二：R291J 标为 dtor 形 stub 的 0x5c9420 静态可达吗？区分判据：四路引用扫描（操作数文本、E8/E9 rel32、全 PE dword、988 类 vfuncs）全 0，且对照 0x5d5d20=13 条、0x5c9440=Megawealth slot0。

## 子代理调度
- 卡 1148 / R291K-CARD-A-hy4 / magpie-anthropic work/cn:hy4flash-free / role=exec / 申请 80 轮 / 实跑 25 轮 / 交付 cardA.py 288 行、cardA.txt 172 行（自测 20/20 PASS）。
- 卡 1149 / R291K-CARD-B-hy4 / magpie-anthropic work/cn:hy4flash-free / role=exec / 申请 80 轮 / 实跑 22 轮 / 交付 cardB.py 375 行、cardB.txt 244 行（自测 24/24 PASS）。
- 卡 1150 / R291K-AUDIT-deepseek / magpie-anthropic work/cn:deepseek-v4.1-flash / role=audit / 申请 50 轮 / 实跑 15 轮 / 交付 audit.txt 163 行（12 项全 PASS）。无 OVERTIME。
- 三张卡与全部 txt 输出 0 CR、0 反引号；lead_recalc.py 亦已改为 0 反引号。

## 结论 A：52 槽 census（H1 成立）
- EXE sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，ImageBase=0x400000，insn.tsv=1,392,706 行严格升序。
- PE 0x7ee5f4 起 52 dword 与 symbols.json Megawealth vfuncs 逐字相等：52/52，唯一地址 52。错位虚表 0x7ee5f5 读 52 dword 与 JSON 52/52 全不等。
- 终止符口径函数体指令数：slot0=12（ret 4）、slot1=2（xor al,al; ret）、slot2=2（xor al,al; ret）、slot3=2（mov al,1; ret 4）、slot35=5。
- 52 槽中含 call 0x5d5d20 的仅 slot0（E8 解码 0x5c9449 → 0x5d5d20）；其余 51 槽该计数为 0。ret4 槽：0/3/5/7/9/13/14/22/29/32/39/40。
- 52 槽入口地址互不重复（共享入口对 0）；多槽共享函数体尾部的 ret 地址（例如 slot14/22 同止于 0x5c0eab、slot37/38 同止于 0x5c0f33），这是别名的重入口尾部，不是入口重叠。
- vtable 槽序非地址单调：slot0=0x5c9440 → slot1=0x5c0e30 地址回退 0x8631。cardA 的 naive_consecutive_order_overlap=9 与主会话按另一口径得 12，属诊断口径差异，不影响真实入口重叠=0，仅作一致性记录。
- slot1 定长 0x30 半开窗口 43 条 vs 终止符口径 2 条，差 41，确实跨入 0x5c0e40；R291J 审计订正再次得到独立复现。
- 988 类 vfuncs 总计 13,204 条；52 槽 VA 中 50 个被至少一个其他类共享，未共享的 2 个为 slot0=0x5c9440 与 slot35=0x5c9430。此为静态共享计数，不推断运行时行为。

## 结论 B：0x5c9420 静态不可达（H1 成立，带边界声明）
- 四路引用扫描对 0x5c9420 全 0：操作数文本 0、E8/E9 rel32 0、全 PE dword 0、988 类 vfuncs 0；错位 0x5c9421/0x5c941f 四路亦全 0。
- 审计另加三通道由主会话独立复算：任意对齐 E8/E9 全 .text 扫描 0、任意对齐 0F 8x 条件跳转扫描 0、thunk 内部入口地址 dword 扫描 0；均支持「静态不可达」且偏保守。
- 对照：0x5c9440 全 PE dword 出现 1 次（文件偏移 0x3ee5f4 / VA 0x7ee5f4），vfuncs 命中 Megawealth slot0；0x5d5d20 文本/rel32 各 13 条（6 jmp + 7 call），地址与 R291J 一致。
- 字节：0x5c9420 起 7 字节 c7 01 f4 e5 7e 00 e9；0x5c9440 起 34 字节 56 8b f1 c7 06 f4 e5 7e 00 e8 d2 c8 00 00 f6 44 24 08 01 74 09 56 e8 e2 f6 1f 00 83 c4 04 8b c6 5e c2。
- 0x5c9411 ret 0x18 后 12 字节全 nop，0x5c9420 起 mov [ecx],0x7ee5f4 → jmp 0x5d5d20（rel32 位移 0xc8f5 实算）；0x5c9440 body 恰 12 条、末址 0x5c9461 < 0x5c9470。
- 边界：静态不可达不等于运行时不可达。虚表派发、表驱动间接调用、计算目标均无法被静态通道排除。把 0x5c9420 称为 deleting thunk 或赋予运行期可达性，仅为静态推断，不是已观测运行时事实。

## 主会话复算（§2.12 规则 D）
- _r291/r291k/lead_recalc.py 一条命令独立复算 42/42 PASS（含审计 12 项的全部实质性数字、审计新增三通道、卡 A/B 的核心判据与反控）。
- 唯一非阻塞口径差异：naive_consecutive_order_overlap 9（cardA/audit）vs 12（主会话按 body-end 口径），已降级为诊断项，不影响 H1/H0 判定。
- 审计提出的两条非阻塞方法论观察（cardA 重叠检测未用 running-max；all_52_VA_referenced_by_Megawealth 为重言式）成立但不改变本轮结论；下轮可做口径加固。
- 全部产物 0 CR / 0 反引号；无后台孤儿进程。

## 未取得（转入下轮）
1. 0x5c9420 若非虚表槽、无静态引用，其运行期是否可达只能由 win-main 动态取证，t628 静态轮不得自行做。
2. Megawealth 构造 0x5c93e0 的调用方对象类型、new size、运行期虚调用落点。
3. 0x5d5d20 其余 12 个引用站点按类族分组与符号化。
4. 次优先门禁 C11 十二永不 FAIL id 现态复测、C7 三死分支自然真实行。
5. 次优先台账 F24/F29 正文精度跨家族审计、F23/F35 禁止预估回填。
