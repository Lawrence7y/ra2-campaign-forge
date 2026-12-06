import hashlib, time
SEC = """
## §1369 · R272 导入表定性收口：0x7e10d0 两片 = KERNEL32/USER32 导入名区 + 影子副本（非虚表），并撤回 R271 的「0x42c290 读 3 单元 6 槽」

**背景.** R271 §1368 的主结果 D 与 F 各有两处依赖 .rdata 0x7e10d0..0x7e1354 / 0x80f2f0..0x80f574 的定性。R272 从「这两片是什么」单点突破，顺带证伪了 F 里的读者归属。

**结论 1（导入表存在且可解，决定性）.** DataDirectory[1] RVA=0x7955c0 → VA 0xb955c0（落在追加的 .detour 节，VA 0xb93000 / vsz 0x2718 / raw 0x497000）。16 条 IMAGE_IMPORT_DESCRIPTOR 的 Name / OFT / FirstThunk 均为 RVA（+0x400000 才解出 dll 名；按 VA 读全是乱码）。15 个 .rdata FirstThunk 被 DataDirectory[12]（IAT RVA=0x3e1000 size=0x608 → VA 0x7e1000..0x7e1608）整体覆盖，另 1 个指向 .detour 0xb93758。.detour 头 dword[8]=0x3e1000 / dword[9]=0x608 与 IAT 目录逐位相同，dword[4]=0x40f0e0 / dword[5]=0x140(=16×20) / dword[10]=0x793000 / dword[11]=0x108。

**结论 2（两片的身份）.** 0x7e10d0 = KERNEL32 IAT（162 thunk），0x7e1394 = USER32 IAT（96 thunk）。**不是 C++ 虚表/静态方法表**。格子里的 258 个值不是代码地址，而是 IMAGE_IMPORT_BY_NAME 的 RVA：+0x400000 后 258/258 解出可打印名，且与 .detour 导入表同 index 的 OFT 名 258/258 完全一致；四个区（含影子 0x80f2f0 / 0x80f5b4）共 516/516 可打印，非导入对照区 0/187。

**结论 3（影子副本）.** 0x80f2f0 起与 0x7e10d0 起偏移 0x2e220 逐字节相同；.data 0x80f0e0 另有 16 条 descriptor 表（DAT，按 dll 名排序，OFT 指向影子名字，FT 指回原 IAT），全映像按 dword 精确搜 0x80f0e0 / 0x80f2f0 / 0x80f220 各 0 引用。

**结论 4（撤回）.** 撤回 R271「四块为 C++ 虚表/静态方法表」（实测为导入名区及影子）；撤回「单函数读 ≥3 单元者仅 1 个（0x42c290，3 单元 6 槽）」——该函数 508 条指令内命中单元槽 0，真正命中在 0x42d214 起的另一函数（单一单元 375 的两个槽）。

**结论 5（更强替代）.** 按 capstone access 位区分读写并排除构造体后：slot 操作数 READ=6491 / WRITE=2521，体外在 2201 站点 / 327 槽 / 83 单元（与 R271 三个数逐数吻合）；把 2201 站点按可达性校验的函数起点归属后得 **634 个读者函数、每个函数读的单元数恒为 1**（直方图 {1:634}，2 站点未归属，0x42c290 不在归属表）。R271「不存在按单元遍历的消费者」由单例升级为 634 函数的更强证据。

**结论 6（保留 24 处清单，剔除 14 处）.** 「表外 24 处 dword 指向 17 个构造项」计数成立；其中 14 处（7 项）落在四个导入名区须剔除，余 10 处 10 项保留：0x50c7e4 / 0x80f0e0 / 0x80f11c / 0x80f1a8 / 0x86e1cc / 0x870dbc / 0x871450 / 0x871fc4 / 0x872da4 / 0xb7b5c8。

**结论 7（7 处格值碰撞是密度巧合）.** 258 格值落在 [0x40f828,0x411064] 的 1552 个对齐 dword 内，该窗口有 44 个构造项（0.028/dword），随机期望 7.31，实测 7；若散在整段 .text 期望仅 1.00。判别点是机制（RVA 读法强制 258/258 解名），不是计数。

**次结果（R272-B 卡，主会话复算采纳）.** 0x87beb8 文件初值 0x007c8f46，全 .text 写命中 0，唯一读站点 0x7cbdaf 的 a1 b8 be 87 00（R271 写的 0x7cbdb0 是该 a1 指令第 2 字节的错位解码）；0x8610b4..0x8650b8 = 16388 字节 / 4097 个 f32，严格单调、写命中 0、5 处读者字节完全一致（d9 04 85 b4 10 86 00），atan(i·k) 单闭式最大残差 1.644e-06（i=3720）而 f32 ulp≈2.2e-16，分段反解 k 得四段 0.0244133528/0.0244127436/0.0244117571/0.0244105363、残差降到 4.7e-07 ⇒ 更像分段线性倒数表；0x8650b8 后是步长 0x200 的整数等差表。

**负控.** 双工具/双口径：RTTI 正控失败故全弃用；导入名解码器非导入区 0/187；+0x40 偏移负控偏松（189/258）故改用「与 .detour 名字逐项一致」；descriptor 的 VA/RVA 口径互斥；0x42c290 读判据配正控 0x4af540（6 命中）与负控 0x401000（0 命中）。

**未取得.** (a) .detour 由谁何时追加，静态不可判；(b) DAT 表与影子区的 0 引用只覆盖「精确等于表首」，计算访问未排除；(c) IAT「先 load 后 call」形态未做两指令窗口分类（仅测得 4798 条绝对引用，call 3458 / mov 960 / jmp 380，371 个格子全部被引用）；(d) 252 单元业务语义仍未绑定。
"""

p = 'lead/GOAL_THREE_TARGETS_20261018.md'
old = open(p, 'rb').read()
assert hashlib.sha256(old).hexdigest() == '4f232349e850116cef61724c46b2fe88b39c822b48716ee68b205ae3a8617235', 'sha mismatch'
assert old.count(b'\r') == 337, 'CR mismatch'
assert old.endswith(b'\n')
bak = 'R17_LEAD_BASELINE/GOAL_THREE_TARGETS_20261018.md.before_r272_' + time.strftime('%Y%m%d_%H%M%S') + '.bak'
with open(bak, 'xb') as f:
    f.write(old)
new = old + SEC.lstrip('\n').encode('utf-8')
with open(p, 'wb') as f:
    f.write(new)
rb = open(p, 'rb').read()
print('BAK', bak)
print('CR', rb.count(b'\r'), 'LF', rb.count(b'\n'), 'bytes', len(rb))
assert rb.count(b'\r') == 337
assert rb.startswith(old)
print('OK CR=337')
