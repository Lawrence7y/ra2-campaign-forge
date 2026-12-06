import hashlib, time

E = """
**2.316 规则 D 勘误（R272-C 审计 #910 复算后采纳/驳回；含我自算的复核）.**

采纳三条（均为我的口径错误，审计数字经我逐条复算成立）：
(1) **FirstThunk 顺序**：我在 2.316 主结果 B 里给的是**升序排列后的集合**，不是表内顺序。表内顺序（desc 0..15）为 xyr 0xb93758 / KERNEL32 0x7e10d0 / USER32 0x7e1394 / GDI32 0x7e1058 / ADVAPI32 0x7e1000 / SHELL32 0x7e138c / ole32 0x7e15c8 / OLEAUT32 0x7e135c / WINMM 0x7e1528 / WSOCK32 0x7e1540 / DDRAW 0x7e1048 / DSOUND 0x7e1050 / VERSION 0x7e1518 / COMCTL32 0x7e1028 / IMM32 0x7e10b4 / binkw32 0x7e1590。集合相等、逐位不等。
(2) **USER32 区间**：我写的 0x7e1394..0x7e14bc 错（0x7e14bc 只是第 74 个单元）。正确为 0x7e1394..0x7e1514（96 单元，末单元 0x7e1510，终止槽 0x7e1514），与 m4 的 end=0x7e1514 一致。
(3) **DAT 表规模**：0x80f0e0 的表是 **15 条活描述符 + 1 终止槽 = 16 槽 = 0x140 字节**（我原写「16 条 descriptor」有误）。.detour hdr dword[5]=0x140 正好等于这个 16 槽字节数；对照 DET 表为 16 活 + 1 终止 = 17 槽 = 0x154，与 DD[1].Size=0x154 逐位一致。

采纳一条更正（我原判据过松）：
(4) **「0 引用」错**：我只查了 VA 形式（dword 恰等于表首 VA），漏了 RVA 形式。实测（RVA 形式）：0x80f0e0 被 .detour+0x10（即 hdr dword[4]）引用 1 处、另有 .rdata 0x80f0e0 自身即 DAT desc[0].OFT；影子 K32 0x80f2f0 被 DAT desc[0].OFT 与 .data 0x8122e4 引用；影子 ADVAPI 0x80f220 被 DAT desc[3].OFT 与 .data 0x8122c8 引用。⇒ 结论改为「VA 形式 0 引用；RVA 形式 1/2/2 引用，其中 .data 0x8122e4 与 0x8122c8 是真正的表外引用者」。

驳回一条（审计更正不成立）：
(5) 审计称「hdr dword[11]=0x108 与 e_lfanew 无关，等于 SizeOfOptionalHeader(0xe0)+0x28」。我复算：.detour+0x40 处确有 MZ 桩（4d5a9000…），其 e_lfanew 字段（+0x3c）**恰为 0x108**；而 MZ+0x108 处 4 字节是 01 00 00 80，**不是 PE\\0\\0 签名**，即该桩在 0x108 处即告结束、后面没有 PE 头。故「读 SizeOfOptionalHeader」在此处读到的是 .detour 自身数据（我实测得 0x3db6，非 0xe0），审计的 0xe0 来源不可复现。我的原判「dword[11]=0x108 = 内嵌 DOS 头的 e_lfanew」成立。

审计的额外正面证据（采纳，强化主结果 A4）：
(6) IAT 全块的引用形态统计：call/jmp dword[m32] **3396**、mov r32,dword[m32] **756**、mov eax,dword[m32] **1**；**取地址/存地址（lea/mov 立即数）站点合计 0**。⇒ 该块从不被当作对象或函数指针表取地址，只被当作 IAT 直接寻址调用/取值，与「虚表」判定不相容。字面量恰为块首 0x7e10d0 的两处 0x4cb4fd（mov ebx,[0x7e10d0]）与 0x7c8490（jmp [0x7e10d0]）也只是首格访问。
"""

ELOCK = """
**规则 D 勘误（审计 #910 复算，采纳 4 条 / 驳回 1 条）.** 采纳：(i) 主结果 B 的 FirstThunk 序列给的是**升序集合**而非表内顺序，表内序为 xyr 0xb93758 / KERNEL32 0x7e10d0 / USER32 0x7e1394 / GDI32 0x7e1058 / ADVAPI32 0x7e1000 / SHELL32 0x7e138c / ole32 0x7e15c8 / OLEAUT32 0x7e135c / WINMM 0x7e1528 / WSOCK32 0x7e1540 / DDRAW 0x7e1048 / DSOUND 0x7e1050 / VERSION 0x7e1518 / COMCTL32 0x7e1028 / IMM32 0x7e10b4 / binkw32 0x7e1590；(ii) USER32 区间应为 0x7e1394..0x7e1514（原写 0x7e14bc 是第 74 单元）；(iii) DAT 表为 **15 活 + 1 终止 = 16 槽 = 0x140 字节**（原写 16 条活描述符错），与 hdr dword[5]=0x140 吻合，对照 DET 为 16 活 + 1 终止 = 17 槽 = 0x154 = DD[1].Size；(iv) 「0 引用」判据只覆盖 VA 形式，补 RVA 形式后得 0x80f0e0 被 .detour hdr dword[4] 引用、影子 0x80f2f0 被 DAT desc[0].OFT 与 .data 0x8122e4 引用、影子 0x80f220 被 DAT desc[3].OFT 与 .data 0x8122c8 引用。驳回：审计称 dword[11]=0x108 = SizeOfOptionalHeader(0xe0)+0x28；我复算 MZ 桩 e_lfanew 字段（+0x3c）**恰为 0x108**、MZ+0x108 处非 PE 签名，原判「0x108 = 内嵌 DOS 头 e_lfanew」成立。审计另给正面证据并采纳：IAT 块引用形态 call/jmp dword[m32] 3396 + mov 756 + mov eax 1，**取地址站点 0**，与虚表不相容。
"""

ELED = """
**规则 D 勘误（审计 #910，采纳 4 驳回 1）.** 采纳：FirstThunk 表内顺序（xyr 起）与升序集合不同；USER32 区间 0x7e1394..0x7e1514；DAT 表 = 15 活 + 1 终止 = 0x140 字节（DET = 16 活 + 1 终止 = 0x154 = DD[1].Size）；「0 引用」应分 VA/RVA 两口径——RVA 形式下 .data 0x8122e4 / 0x8122c8 为真实表外引用者。驳回：审计把 hdr dword[11]=0x108 解释为 SizeOfOptionalHeader+0x28，实测 MZ 桩 e_lfanew 恰为 0x108 且其后无 PE 头，原判成立。审计正面证据采纳：IAT 块被 call/jmp dword[m32] 3396 + mov 756 + mov eax 1 引用，取地址站点 0。
"""

P = [('lead/next_re_20261117_r14/R14_COMMON.md', 1081, E),
     ('lead/LEAD_LOCK', 137, ELOCK),
     ('lead/GOAL_THREE_TARGETS_20261018.md', 337, ELED)]
for p, cr, body in P:
    old = open(p, 'rb').read()
    assert old.count(b'\r') == cr, (p, old.count(b'\r'))
    assert old.endswith(b'\n')
    bak = 'R17_LEAD_BASELINE/%s.before_r272_ruleD_%s.bak' % (
        p.split('/')[-1], time.strftime('%Y%m%d_%H%M%S'))
    with open(bak, 'xb') as f:
        f.write(old)
    open(p, 'wb').write(old + body.lstrip('\n').encode('utf-8'))
    rb = open(p, 'rb').read()
    assert rb.startswith(old) and rb.count(b'\r') == cr
    print('%-50s CR=%d LF=%d' % (p, rb.count(b'\r'), rb.count(b'\n')))
print('OK')
