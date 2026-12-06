import hashlib, time

SEC = """## §1368 · R271 构造表 3944 项消费方式：_initterm 静态构造器数组 + 链条闭合到入口点

问题. R270 遗留「252 单元槽块的消费函数未定位」。本轮上推一层：3944 项构造表本身由谁消费。候选 H1 循环遍历并 call / H2 逐个直接 call / H3 死数据。

结论. H1 成立，H2、H3 否定。0x812000 是 C 运行库静态构造函数指针数组，由 MSVC 风格 _initterm(begin,end) 遍历：遍历器 0x7cbed3（字节 56 8b 74 24 08 3b 74 24 0c 73 0d 8b 06 85 c0 74 02 ff d0 83 c6 04 eb ed 5e c3）按 4 字节步长取指针、跳过空项、逐项 call eax。调用链：PE 入口点 0x7cd80f → 0x7cd8b4 的 E8 相对调用 → 静态初始化函数 0x7cbdaf（字节 a1 b8 be 87 00 / 85 c0 / 74 02 / ff d0 / 68 bc 5d 81 00 / 68 a8 5d 81 00 / e8 0a 01 00 00 / 68 a4 5d 81 00 / 68 00 20 81 00 / e8 fb 00 00 00 / 83 c4 10 / c3）→ 先 _initterm(0x815da8,0x815dbc) 跑 4 个析构指针（0x7c979c / 0x7cb33d / 0x7d386a / 0x7d9fac），再 _initterm(0x812000,0x815da4) 跑 3944 个构造函数。边界算术 (0x815da4 − 0x812000)/4 = 3945 = 1 哨兵 + 3944 项，与 R270 表长逐位吻合。

H2 否定三项独立计数：全 .text 可续扫描（1 394 120 条指令、66 个无效字节各跳 1 字节续扫）中，立即数或绝对 disp 等于任一入口地址的站点 0；第三方 objdump 1 392 528 行文本中入口地址出现 0 次；全映像两口径搜 0x7cbdaf 指针持有者 0。H3 否定：对表区 [0x812000,0x815da4) 的地址引用全映像 8 处（7 .text + 1 .rsrc），唯一真正指向表首的是 0x7cbdce 的 push 0x812000，表首值在全映像仅出现 1 次。

副结果一（独立线）. 表外另有 24 处 dword 等于某入口地址（.text 1 / .rdata 17 / .data 5 / .rsrc 1），指向 17 个不同构造项（索引 54 178 182 185 199 201 202 204 210 217 223 1910 2215 2570 2729 2993 3869）；其中 .rdata 0x7e10d0..0x7e1354（162 连续代码指针含 5 入口）、0x7e1394..0x7e1510（96 含 2），以及 0x80f2f0..0x80f574、0x80f5b4..0x80f730 两组副本，为 C++ 虚表/静态方法表块。该 17 项与 252 单元零交集、与 18 单 ret 项零交集。

副结果二（写侧闭合）. 4536 个单元槽全部在 252 个单元构造函数自身体内被写（每槽恰 1 写站点），唯一例外槽 0x8b4098 另有外部写站点 0x4e44ae（单元 1123 第 4 槽）；槽区间 0x87e190..0xb78120 全 ≥ 0x87e000（BSS 无初值）⇒ 运行期由这批构造函数填充。

副结果三（读侧散点）. 排除构造函数体后，外部读站点 2201 个 / 327 槽 / 83 个单元（共 252）；单函数读 ≥3 单元者仅 1 个（0x42c290，3 单元 6 槽）；读侧集中在单元内 pos 11/13/14/15（445/371/424/416 次）而写侧 18 位置各 252 次均匀。83/252 覆盖率与表驱动遍历应有的 252/252 不符 ⇒ 不存在按单元遍历的业务消费者。

负控. N1 objdump 与 capstone 双口径均得入口地址 0 引用；N2 可续性对照（指令数 1 394 120 vs 文本行 1 392 528 量级一致）；N3 边界算术独立吻合；N4 换成表后区 [0x815da8,0x815dbc) 恰有 0x7cbdbf / 0x7cbdba 两 push 指向，判据不过松；N5 E8 位移由字节算得与 capstone 一致。

自抓错 4 条. ①m2/m3/m5/m6 的「可续」是假的（块内 disasm 失败即推进整 64KB），写槽覆盖仅 3191/4536，m7 改跳 1 字节后为 4536/4536，前四版结论一度不可信；②单元首版用重叠窗口，COVER 仅 252，步进 13 后为 3276；③第一版只查绝对 disp 与 mov/lea 立即数，漏 push，补后才找到 0x7cbdce；④prologue 回溯用固定 0x40000 偏移切片得 0xb62af0 跑飞，改按 PointerToRawData 现算后得 0x7cbd7a / 0x7cbdaf。

未取得. (a) 0x87beb8 守卫变量只有 0x7cbdb0 一处读、无写者，静态不能定其运行期值；(b) 0x7cbdaf / 0x7cbd7a 在 .text 无指针持有者，只能经入口点 E8 进入，是否另有计算入口未排除；(c) 252 单元各自业务语义仍未绑定；(d) 17 虚表项与 252 单元的业务关系缺证据；(e) BSS 运行期值需 win-main 动态采样。

子代理. #903 hy4 免费 / exec / 未产出 REPORT.md（进程退出无交付，其 run.py 与 run2.log 部分输出保留；其「单元」定义误取为单函数内 13 条指令，被主会话否决）；#904 hy4 免费 / exec / 交付完整（_r271/work_B/REPORT.md 76 行、leftovers.tsv、rets.tsv、out.txt），主会话按其结论复核；#905 deepseek / audit / 见本轮末尾实测轮次。
"""

p = 'lead/GOAL_THREE_TARGETS_20261018.md'
old = open(p, 'rb').read()
h0 = hashlib.sha256(old).hexdigest()
cr0 = old.count(b'\r')
print('BASE sha', h0, 'CR', cr0, 'LF', old.count(b'\n'))
assert cr0 == 337, 'CR mismatch before write'
assert old.endswith(b'\n'), 'no trailing LF'
bak = 'R17_LEAD_BASELINE/GOAL_THREE_TARGETS_20261018.md.before_r271_s1368_' + time.strftime('%Y%m%d_%H%M%S') + '.bak'
with open(bak, 'xb') as f:
    f.write(old)
with open(p, 'wb') as f:
    f.write(old + SEC.encode('utf-8'))
rb = open(p, 'rb').read()
print('BAK', bak)
print('NEW sha', hashlib.sha256(rb).hexdigest())
print('CR', rb.count(b'\r'), 'LF', rb.count(b'\n'))
assert rb.count(b'\r') == 337, 'CR changed'
assert rb.startswith(old), 'prefix altered'
print('OK CR=337 preserved')
