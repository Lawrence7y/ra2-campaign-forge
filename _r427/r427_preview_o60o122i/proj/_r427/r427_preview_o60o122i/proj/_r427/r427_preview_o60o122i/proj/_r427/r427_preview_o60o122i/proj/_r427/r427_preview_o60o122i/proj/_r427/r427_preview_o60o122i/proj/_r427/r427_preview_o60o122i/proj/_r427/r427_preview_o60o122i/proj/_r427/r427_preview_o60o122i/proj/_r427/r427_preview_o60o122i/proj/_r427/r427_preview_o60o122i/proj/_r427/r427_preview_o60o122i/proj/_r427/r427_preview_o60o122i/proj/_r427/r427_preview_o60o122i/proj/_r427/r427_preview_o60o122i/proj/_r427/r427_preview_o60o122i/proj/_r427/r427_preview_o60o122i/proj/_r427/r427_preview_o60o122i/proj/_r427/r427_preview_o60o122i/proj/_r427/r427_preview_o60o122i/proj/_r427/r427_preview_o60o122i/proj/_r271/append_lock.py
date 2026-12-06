import hashlib, time

SEC = """
## RH · R17 第 271 轮（2026-12-01）· 构造表 3944 项消费方式定性：C 运行库 _initterm 静态构造器数组，链条闭合到 PE 入口点（0x7cd80f → 0x7cd8b4 → 0x7cbdaf → _initterm 0x7cbed3 → [0x812000,0x815da4)）

**问题.** R270 遗留「252 个单元槽块的消费函数未定位」。本轮上推一层：3944 项构造表本身由谁消费。候选 H1 循环遍历整表并 call 每一项 / H2 无循环、逐个直接 call / H3 静态无消费者（死数据）。

**主结果 A（决定性，H1 成立）.** 0x812000 是 C 运行库静态构造函数指针数组，由 MSVC 风格 _initterm(begin,end) 消费。遍历器 0x7cbed3 字节序列 56 8b 74 24 08 3b 74 24 0c 73 0d 8b 06 85 c0 74 02 ff d0 83 c6 04 eb ed 5e c3；逐条语义 push esi / esi=[esp+8] / cmp esi,[esp+0xc] / jae 结束 / eax=[esi] / test eax,eax / je 跳过 / **call eax** / esi+=4 / jmp 回环 / pop esi / ret。

**主结果 B（链条闭合到入口点）.** PE 入口点 0x7cd80f；入口点内 0x7cd8b4 是 E8 相对调用指向 0x7cbdaf（由字节级 site+5+rel 求得，不依赖反汇编器）；0x7cbdaf 体字节 a1 b8 be 87 00 / 85 c0 / 74 02 / ff d0 / 68 bc 5d 81 00 / 68 a8 5d 81 00 / e8 0a 01 00 00 / 68 a4 5d 81 00 / 68 00 20 81 00 / e8 fb 00 00 00 / 83 c4 10 / c3；先 _initterm(0x815da8,0x815dbc) 跑 4 个析构指针（0x7c979c / 0x7cb33d / 0x7d386a / 0x7d9fac），再 _initterm(0x812000,0x815da4) 跑 3944 个构造函数。边界 (0x815da4 − 0x812000)/4 = **3945** = 1 哨兵 + 3944 项，与 R270 表长逐位吻合；末项 0x7bc950+4 = 0x7bc954 < 0x815da4（4 字节排布、末项后有对齐余量）。

**主结果 C（H2/H3 否定）.** 全 .text 可续扫描 1 394 120 条指令（66 个无效字节各跳 1 字节续扫，未整段中断）：立即数或绝对 disp 等于任一入口地址的站点 **0**；objdump 1 392 528 行文本中入口地址出现 **0** 次；全映像 dword 与非对齐 4 字节两口径搜 0x7cbdaf 持有者 **0**。对表区 [0x812000,0x815da4) 的地址引用全映像 **8** 处（7 .text + 1 .rsrc），逐一核对后只有 0x7cbdce 的 push 0x812000 真正指向表首；表首值在全映像仅出现 **1** 次。

**主结果 D（17 项另有指针持有者，独立线）.** 表外 **24** 处 dword 等于某入口地址（.text 1 / .rdata 17 / .data 5 / .rsrc 1），指向 **17 个不同构造项**：54 178 182 185 199 201 202 204 210 217 223 1910 2215 2570 2729 2993 3869。.rdata 0x7e10d0..0x7e1354（162 连续代码指针含 5 入口）、0x7e1394..0x7e1510（96 含 2）、0x80f2f0..0x80f574、0x80f5b4..0x80f730 为 C++ 虚表/静态方法表块。该 17 项与 252 单元**零交集**、与 18 单 ret 项**零交集**。

**主结果 E（写侧闭合）.** **4536** 个单元槽全部在 252 个单元构造函数自身体内被写，每槽恰 1 写站点；唯一例外槽 0x8b4098 另有外部写站点 0x4e44ae（单元 1123 第 4 槽）。槽区间 0x87e190..0xb78120 全 ≥ 0x87e000（BSS 无初值）⇒ 运行期由这批构造函数填充。与 A/B 互锁：表被执行 ⇒ 槽被写。

**主结果 F（读侧散点，无按单元遍历的业务消费者）.** 排除构造函数体后外部读站点 **2201** 个 / **327** 槽 / **83** 个单元（共 252）；单函数读 ≥3 单元者仅 **1** 个（0x42c290，3 单元 6 槽）；读侧集中 pos 11/13/14/15（445/371/424/416 次）而写侧 18 位置各 252 次均匀。83/252 覆盖率与表驱动遍历应有的 252/252 不符。

**负控.** N1 objdump 与 capstone 双口径均得入口地址 0 引用（非单工具假 0）；N2 可续性对照（指令数 1 394 120 vs 文本行 1 392 528 量级一致）；N3 边界算术独立吻合非拟合；N4 换成表后区 [0x815da8,0x815dbc) 恰有 0x7cbdbf / 0x7cbdba 两 push 指向，判据不过松；N5 E8 位移由字节算得与 capstone 一致。

**自抓错 4 条.** ①m2/m3/m5/m6 的「可续」是假的——块内 disasm 失败即推进整 64KB，写槽覆盖仅 **3191/4536**；m7 改遇无效字节跳 1 字节后 **4536/4536**，前四版「无引用」结论一度不可信（最终仍成立，但只采信 m7 之后数据）；②单元首版用重叠窗口，COVER 仅 252，步进 13 后 **3276**；③第一版只查绝对 disp 与 mov/lea 立即数，漏 **push**，补后才找到 0x7cbdce；④prologue 回溯用固定 0x40000 偏移切片得「函数体 0xb62af0」跑飞，改按 PointerToRawData 现算后得 0x7cbd7a / 0x7cbdaf。

**未取得.** (a) 0x87beb8 守卫变量全映像只有 0x7cbdb0 一处读、无写者，静态不能定其运行期值（决定构造批跑一次或每次启动）;(b) 0x7cbdaf / 0x7cbd7a 在 .text 无任何指针持有者（对齐/非对齐两口径均 0），只能经入口点 E8 进入，是否另有计算得到的入口未排除;(c) 252 单元各自业务语义仍未绑定——本轮只证「槽被谁写、有无被遍历消费」，未证「槽被谁读去做决策»;(d) 17 个虚表持有项与 252 单元两条线如何被同一批对象使用缺证据;(e) BSS 运行期值需 win-main 动态采样。

**子代理.** #903 hy4 免费 / exec / 进程退出**未交付 REPORT.md**（仅留 run.py 与 run2.log；其「单元」定义误取为单函数内 13 条指令，被主会话否决，不采信其任何数字）；#904 hy4 免费 / exec / 交付完整（_r271/work_B/REPORT.md 76 行 + leftovers.tsv + rets.tsv + out.txt），其 Q1 不成立（312 项非连续槽区、294 空洞、局部最长 16 步链 5 块）与 Q2 不能区分（18 项成 10 个 run、蒙特卡洛 20000 次聚集率 0）经主会话复算采纳；#905 deepseek / audit / 见本轮实测记录。并发峰值 2，派单时实测 MAX_SUBAGENTS 在 3~4 间波动，全程未超额。
"""

p = 'lead/LEAD_LOCK'
old = open(p, 'rb').read()
print('BASE sha', hashlib.sha256(old).hexdigest(), 'CR', old.count(b'\r'), 'LF', old.count(b'\n'))
assert old.count(b'\r') == 137, 'CR mismatch'
assert old.endswith(b'\n')
bak = 'R17_LEAD_BASELINE/LEAD_LOCK.before_r271_RH_' + time.strftime('%Y%m%d_%H%M%S') + '.bak'
with open(bak, 'xb') as f:
    f.write(old)
with open(p, 'wb') as f:
    f.write(old + SEC.encode('utf-8'))
rb = open(p, 'rb').read()
print('BAK', bak)
print('NEW sha', hashlib.sha256(rb).hexdigest())
print('CR', rb.count(b'\r'), 'LF', rb.count(b'\n'))
assert rb.count(b'\r') == 137, 'CR changed'
assert rb.startswith(old)
print('OK CR=137 preserved')
