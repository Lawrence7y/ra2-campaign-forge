import hashlib, time, os

SEC = """
## 2.315 · R271 构造表 3944 项的消费方式定性：C 运行库 _initterm 静态构造器数组，链条闭合到 PE 入口点（0x7cd80f → 0x7cd8b4 → 0x7cbdaf → _initterm 0x7cbed3 → [0x812000,0x815da4)）

**问题.** R270 遗留「252 个单元槽块的消费函数未定位」。本轮上推一层：3944 项构造表本身由谁消费。候选：H1 循环遍历整表并 call；H2 逐个直接 call；H3 静态无消费者（死数据）。

**主结果 A（决定性，H1 成立）.** 0x812000 不是普通数据表，而是 **C 运行库静态构造函数指针数组**，由 MSVC 风格 _initterm(begin,end) 消费。遍历器 0x7cbed3 字节序列 56 8b 74 24 08 3b 74 24 0c 73 0d 8b 06 85 c0 74 02 ff d0 83 c6 04 eb ed 5e c3，语义逐条为 push esi / esi=[esp+8] / cmp esi,[esp+0xc] / jae 结束 / eax=[esi] / test eax,eax / je 跳过 / **call eax** / esi+=4 / jmp 回环 / pop esi / ret。

**主结果 B（调用链闭合到入口点）.** PE 入口点 0x7cd80f（AddressOfEntryPoint+0x400000）；入口点内 0x7cd8b4 是一条 E8 相对调用指向 0x7cbdaf（字节级 site+5+rel 求得，不依赖反汇编器）；0x7cbdaf 体字节 a1 b8 be 87 00 / 85 c0 / 74 02 / ff d0 / 68 bc 5d 81 00 / 68 a8 5d 81 00 / e8 0a 01 00 00 / 68 a4 5d 81 00 / 68 00 20 81 00 / e8 fb 00 00 00 / 83 c4 10 / c3，即先跑析构批 _initterm(0x815da8,0x815dbc)（4 个代码指针 0x7c979c / 0x7cb33d / 0x7d386a / 0x7d9fac），再跑构造批 _initterm(0x812000,0x815da4)。边界核验：(0x815da4 − 0x812000)/4 = **3945** = 1 个 0 哨兵 + 3944 项，与 R270 表长逐位吻合；末项 0x7bc950+4 = 0x7bc954 < 0x815da4，说明区间按 4 字节排布、末项后有对齐余量。

**主结果 C（H2/H3 否定）.** 全 .text 可续扫描（1 394 120 条指令，66 个无效字节各自跳 1 字节续扫，未整段中断）：立即数或绝对 disp 等于 3944 个入口地址之一的站点 **0**；第三方 objdump 线性文本核验 1 392 528 行中入口地址出现 **0** 次；全映像按 dword 与按非对齐 4 字节两口径搜 0x7cbdaf 指针持有者 **0**。对 [0x812000,0x815da4) 的地址引用全映像仅 8 处（7 .text + 1 .rsrc），逐一核对后只有 0x7cbdce 的 push 0x812000 真正指向表首；表首值在全映像出现 **1** 次（即该 push 立即数）。故消费者唯一。

**主结果 D（表项另有 17 个指针持有者，属独立线）.** 表外另有 **24** 处 dword 等于某入口地址（.text 1 / .rdata 17 / .data 5 / .rsrc 1），指向 **17 个不同构造项**：索引 54 178 182 185 199 201 202 204 210 217 223 1910 2215 2570 2729 2993 3869。其中 .rdata 0x7e10d0..0x7e1354（162 连续代码指针，含 5 个入口）、0x7e1394..0x7e1510（96 个，含 2 个），以及 .rdata 内 0x80f2f0..0x80f574、0x80f5b4..0x80f730 两组同类副本，是典型 C++ 虚表/静态方法表块。这 17 项与 252 个 13 函数单元**零交集**、与 18 个单 ret 项**零交集**。

**主结果 E（写侧闭合，证明构造函数确实执行）.** 4536 个单元槽全部在 252 个单元构造函数自身函数体内被写，每槽恰 1 个写站点；唯一例外槽 0x8b4098 另有 1 个外部写站点 0x4e44ae（单元 1123 的第 4 号槽）。4536 槽最小 0x87e190、最大 0xb78120，全部 ≥ 0x87e000（BSS，文件无初值）⇒ 运行期由这 3944 个构造函数填充。与 A/B 互锁：表被执行 ⇒ 槽被写。

**主结果 F（读侧散点，不存在跨单元遍历消费）.** 排除构造函数自身后，外部对单元槽的读站点 2201 个、涉及 327 槽、**83/252** 个单元。单函数读 ≥3 个不同单元者仅 1 个（0x42c290，3 单元 6 槽），按 74 个可归并读函数计属噪声。单元内相对偏移的读分布集中于 pos 11/13/14/15（445/371/424/416 次），而写分布 18 个位置各 252 次均匀 ⇒ 外部读者只关心部分槽。覆盖率 83/252 与「表驱动遍历」应有的 252/252 不符。

**负控.** N1 objdump 与 capstone 双独立口径都得入口地址 0 引用（非单工具假 0）；N2 可续性：66 个无效字节逐字节跳过，capstone 指令数 1 394 120 与 objdump 文本行 1 392 528 量级一致；N3 表边界算术 (0x815da4−0x812000)/4 = 3945 与表长独立吻合，非拟合；N4 把区间换成表后区 [0x815da8,0x815dbc) 同样恰有 0x7cbdbf / 0x7cbdba 两条 push 指向，判据不过松；N5 0x7cd8b4 的 E8 相对位移由字节算得，与 capstone 一致。

**自抓错 4 条.** ①m2/m3/m5/m6 的「可续」是假的——disasm 在块内失败时直接把起点推进整个 64KB 块，写槽覆盖只有 **3191/4536**，m7 改为遇无效字节跳 1 字节后覆盖变 **4536/4536**，前四版「无引用」结论因此一度不可信（最终仍成立但必须用 m7 之后的数据）；②首次算单元用重叠窗口试探得 UNITS=252 但 COVER 仅 252，改为步进 13 后 COVER=3276；③把「表内 0x812xxx 引用为 0」误当「无消费者」，真实指向表首的是一条 **push 立即数**，第一版只查绝对内存 disp 与 mov/lea 立即数，补 push 后才找到 0x7cbdce；④prologue 回溯用固定 0x40000 偏移切片，得「函数体 0xb62af0」完全跑飞，改按段 PointerToRawData 现算偏移后得 0x7cbd7a / 0x7cbdaf。

**未取得.** (a) 0x87beb8「已初始化」守卫变量全映像只有 0x7cbdb0 一处读、无写者，静态不能判定其运行期取值（决定构造批跑一次还是每次启动）;(b) 0x7cbdaf 与 0x7cbd7a 在 .text 无任何指针持有者（对齐/非对齐两口径均 0），只能从入口点 E8 直接调用进入，是否另有计算得到的入口未排除;(c) 252 个单元各自业务语义仍未绑定，本轮只证「槽被谁写、有无被遍历消费」，未证「槽被谁读去做决策」;(d) 17 个虚表持有项与 252 单元两条线如何被同一批对象使用缺证据;(e) BSS 运行期值需 win-main 动态采样。
"""

p = 'lead/next_re_20261117_r14/R14_COMMON.md'
old = open(p, 'rb').read()
assert hashlib.sha256(old).hexdigest() == '72e9e3534059b5fca7184b066f5a8a7a0e51aa0d9ef8b964da15ae65c62a1c1a', 'sha mismatch'
assert old.count(b'\r') == 1081, 'CR mismatch'
assert old.endswith(b'\n')
bak = 'R17_LEAD_BASELINE/R14_COMMON.md.before_r271_' + time.strftime('%Y%m%d_%H%M%S') + '.bak'
with open(bak, 'xb') as f:
    f.write(old)

new = old + b'\n' + SEC.lstrip('\n').encode('utf-8')
with open(p, 'wb') as f:
    f.write(new)
rb = open(p, 'rb').read()
print('BAK', bak)
print('sha', hashlib.sha256(rb).hexdigest())
print('CR', rb.count(b'\r'), 'LF', rb.count(b'\n'))
assert rb.count(b'\r') == 1081, 'CR changed!'
assert rb.startswith(old), 'prefix altered'
print('OK CR=1081 preserved, prefix intact')
