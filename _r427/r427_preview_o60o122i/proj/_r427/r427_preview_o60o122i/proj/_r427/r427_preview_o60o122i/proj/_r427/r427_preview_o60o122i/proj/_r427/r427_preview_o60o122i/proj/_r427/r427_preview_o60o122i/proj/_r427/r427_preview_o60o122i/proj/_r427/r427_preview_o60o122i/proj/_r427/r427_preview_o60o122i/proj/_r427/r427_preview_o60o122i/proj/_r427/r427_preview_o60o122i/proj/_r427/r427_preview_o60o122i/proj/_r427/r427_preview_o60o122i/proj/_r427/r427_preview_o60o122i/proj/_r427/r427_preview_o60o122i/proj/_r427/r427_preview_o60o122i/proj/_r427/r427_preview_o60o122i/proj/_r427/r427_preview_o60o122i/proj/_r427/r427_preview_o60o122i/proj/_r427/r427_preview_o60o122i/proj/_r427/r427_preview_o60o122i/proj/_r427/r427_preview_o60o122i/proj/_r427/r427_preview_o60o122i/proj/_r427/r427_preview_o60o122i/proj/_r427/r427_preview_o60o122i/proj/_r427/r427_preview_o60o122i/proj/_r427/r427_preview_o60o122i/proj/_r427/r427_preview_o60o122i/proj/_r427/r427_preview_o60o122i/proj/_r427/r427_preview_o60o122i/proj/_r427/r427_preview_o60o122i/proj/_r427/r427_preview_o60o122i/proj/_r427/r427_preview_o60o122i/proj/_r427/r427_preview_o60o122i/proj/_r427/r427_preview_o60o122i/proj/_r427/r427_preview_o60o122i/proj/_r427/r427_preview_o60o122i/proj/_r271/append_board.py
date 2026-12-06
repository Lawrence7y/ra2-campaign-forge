import hashlib, time

SEC = """
## R271（2026-12-01）· 构造表 3944 项 = C 运行库 _initterm 静态构造器数组；链条闭合到 PE 入口点 0x7cd80f

开局问题：R270 遗留「252 个单元槽块的消费函数未定位」。本轮上推一层问「3944 项构造表本身由谁消费」，候选 H1 循环遍历整表并 call / H2 逐个直接 call / H3 死数据。

主结果（按取得顺序）：
- 遍历器 0x7cbed3 字节 56 8b 74 24 08 3b 74 24 0c 73 0d 8b 06 85 c0 74 02 ff d0 83 c6 04 eb ed 5e c3，语义为 MSVC _initterm：按 4 字节步长遍历 [begin,end)、跳过空项、逐项 call eax。
- 静态初始化函数 0x7cbdaf 字节 a1 b8 be 87 00 / 85 c0 / 74 02 / ff d0 / 68 bc 5d 81 00 / 68 a8 5d 81 00 / e8 0a 01 00 00 / 68 a4 5d 81 00 / 68 00 20 81 00 / e8 fb 00 00 00 / 83 c4 10 / c3：先 _initterm(0x815da8,0x815dbc)（4 个析构指针 0x7c979c / 0x7cb33d / 0x7d386a / 0x7d9fac），再 _initterm(0x812000,0x815da4)（3944 个构造函数）。
- PE 入口点 0x7cd80f；0x7cd8b4 的 E8 相对调用指向 0x7cbdaf，由字节级 site+5+rel 求得，不依赖反汇编器。
- 边界算术 (0x815da4 − 0x812000)/4 = 3945 = 1 哨兵 + 3944 项，与 R270 表长逐位吻合；末项 0x7bc950+4 = 0x7bc954 < 0x815da4。
- H2 三项独立否定：可续全 .text 扫描（1 394 120 指令、66 个无效字节各跳 1 字节）中立即数/绝对 disp 等于任一入口地址站点 0；objdump 1 392 528 行文本中入口地址 0 次；全映像两口径 0x7cbdaf 指针持有者 0。
- H3 否定：表区地址引用全映像 8 处，只有 0x7cbdce 的 push 0x812000 真正指向表首，表首值全映像仅出现 1 次。
- 副结果：表外 24 处 dword 指向 17 个构造项（54 178 182 185 199 201 202 204 210 217 223 1910 2215 2570 2729 2993 3869），其中 .rdata 0x7e10d0..0x7e1354（162 指针含 5）、0x7e1394..0x7e1510（96 含 2）、0x80f2f0..0x80f574、0x80f5b4..0x80f730 为 C++ 虚表块；与 252 单元、18 单 ret 项均零交集。
- 写侧闭合：4536 个单元槽全部在 252 单元构造函数自身体内被写（每槽 1 写站点），唯一例外槽 0x8b4098 另有外部写站点 0x4e44ae（单元 1123 第 4 槽）；槽区间 0x87e190..0xb78120 全 ≥ 0x87e000（BSS），运行期由这批构造函数填充。
- 读侧散点：外部读站点 2201 / 327 槽 / 83 单元（共 252）；单函数读 ≥3 单元者仅 1 个（0x42c290）；读侧集中 pos 11/13/14/15（445/371/424/416）而写侧 18 位置各 252 次均匀；83/252 覆盖率与表驱动遍历应有的 252/252 不符。

负控：N1 双工具都得 0（非单工具假 0）；N2 指令数 1 394 120 vs objdump 文本 1 392 528 量级一致；N3 边界算术独立吻合非拟合；N4 换成表后区恰有 2 条 push 指向，判据不过松；N5 E8 位移字节算得与 capstone 一致。

自抓错 4 条：①m2/m3/m5/m6 假「可续」(块内失败即推进 64KB)，写槽覆盖仅 3191/4536，m7 跳 1 字节后 4536/4536；②单元首版重叠窗口 COVER 仅 252，步进 13 后 3276；③首版漏 push 立即数（只查绝对 disp 与 mov/lea 立即数），补后才找到 0x7cbdce；④prologue 回溯固定 0x40000 切片得 0xb62af0 跑飞，改按 PointerToRawData 现算后得 0x7cbd7a / 0x7cbdaf。

未取得：(a) 0x87beb8 守卫变量只有 0x7cbdb0 一处读、无写者，静态不能定其运行期值；(b) 0x7cbdaf / 0x7cbd7a 在 .text 无指针持有者，只能经入口点 E8 进入，是否另有计算入口未排除；(c) 252 单元业务语义仍未绑定（本轮证了「谁写槽、有无遍历消费」，未证「谁读槽做决策」）；(d) 17 虚表项与 252 单元的业务关系缺证据；(e) BSS 运行期值需 win-main 动态采样。

子代理：#903 hy4 免费 / exec / 进程退出未交付 REPORT.md（仅 run.py 与 run2.log；其「单元」误取为单函数内 13 条指令，主会话否决，不采信其数字）；#904 hy4 免费 / exec / 交付完整（REPORT.md 76 行 + leftovers.tsv + rets.tsv + out.txt），Q1 不成立与 Q2 不能区分两结论经主会话复算采纳；#905 deepseek / audit / 见本轮记录。并发峰值 2，派单时 MAX_SUBAGENTS 实测 3~4，全程未超额。
"""

p = 'lead/next_re_20261117_r14/STATUS_BOARD.md'
old = open(p, 'rb').read()
print('BASE sha', hashlib.sha256(old).hexdigest(), 'CR', old.count(b'\r'), 'LF', old.count(b'\n'))
assert old.count(b'\r') == 0, 'CR not 0'
assert old.endswith(b'\n')
before_lines = old.count(b'\n')
bak = 'R17_LEAD_BASELINE/STATUS_BOARD.md.before_r271_' + time.strftime('%Y%m%d_%H%M%S') + '.bak'
with open(bak, 'xb') as f:
    f.write(old)
with open(p, 'wb') as f:
    f.write(old + SEC.encode('utf-8'))
rb = open(p, 'rb').read()
after_lines = rb.count(b'\n')
print('BAK', bak)
print('NEW sha', hashlib.sha256(rb).hexdigest())
print('CR', rb.count(b'\r'), 'LF', after_lines, 'delta', after_lines - before_lines)
assert rb.count(b'\r') == 0
assert rb.startswith(old)
assert after_lines <= 300, 'board over 300 lines: %d' % after_lines
print('OK board lines', after_lines, '<= 300')
