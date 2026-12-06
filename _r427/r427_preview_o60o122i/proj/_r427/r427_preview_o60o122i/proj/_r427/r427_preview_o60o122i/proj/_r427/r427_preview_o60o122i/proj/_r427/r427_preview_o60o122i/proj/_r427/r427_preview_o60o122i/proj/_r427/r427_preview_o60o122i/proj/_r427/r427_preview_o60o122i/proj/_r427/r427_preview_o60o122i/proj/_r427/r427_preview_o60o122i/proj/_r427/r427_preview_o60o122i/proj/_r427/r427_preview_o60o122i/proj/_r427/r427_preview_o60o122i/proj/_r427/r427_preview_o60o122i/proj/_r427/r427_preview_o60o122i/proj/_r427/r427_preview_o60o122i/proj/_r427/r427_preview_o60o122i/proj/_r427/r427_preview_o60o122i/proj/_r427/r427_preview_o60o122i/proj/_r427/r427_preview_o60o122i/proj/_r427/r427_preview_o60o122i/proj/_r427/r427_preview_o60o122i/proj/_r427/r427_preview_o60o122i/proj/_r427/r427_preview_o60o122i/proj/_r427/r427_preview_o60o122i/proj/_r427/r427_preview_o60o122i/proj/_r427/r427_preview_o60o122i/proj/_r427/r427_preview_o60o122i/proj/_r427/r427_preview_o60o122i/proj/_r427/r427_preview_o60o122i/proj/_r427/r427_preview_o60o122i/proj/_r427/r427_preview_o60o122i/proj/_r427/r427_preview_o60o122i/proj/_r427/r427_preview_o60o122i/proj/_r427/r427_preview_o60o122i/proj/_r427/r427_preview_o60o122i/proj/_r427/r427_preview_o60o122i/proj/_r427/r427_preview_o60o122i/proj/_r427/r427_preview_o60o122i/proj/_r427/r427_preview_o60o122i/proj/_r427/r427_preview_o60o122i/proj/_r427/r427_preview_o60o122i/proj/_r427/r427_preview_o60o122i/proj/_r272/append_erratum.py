import hashlib, time

P = {
 'r14': ('lead/next_re_20261117_r14/R14_COMMON.md', 1081, 'append'),
 'lock': ('lead/LEAD_LOCK', 137, 'append'),
 'ledger': ('lead/GOAL_THREE_TARGETS_20261018.md', 337, 'append'),
}

E14 = """
**2.316 勘误（同轮追加，关闭未取得 (c)）.** 2.316 的「未取得 (c)」写「IAT 的『先 load 后 call』形态未做两指令窗口分类」。本轮收口前补测（m18/m19）：判据为 `mov reg,[cell]` 后同一基本块内无分支、≤2 条指令内 `call/jmp reg`。全 .text 1 394 444 条指令中，直接形 `call/jmp [cell]` **3838** 处，两指令形 **79** 处（样例 call@0x4077b2 / mov@0x4077aa / esi / cell 0x7e11f0；call@0x4c8509 / mov@0x4c8501 / edi / cell 0x7e13dc）。负控：同一检测器换非 IAT 格子 0x7e1610..0x7e162c 得 direct 0 / pairs 0；换构造表头 0x812000..0x812040 亦 0/0。⇒ IAT 被两种形态同时消费，R271 的「四块虚表」判定无第二种解释空间，该项由「未取得」转为「已闭合」；仍未取得的只剩 (a)(b)(d)。
"""

ELOCK = """
**增补（同轮，关闭未取得 (c)）.** 补测 IAT 的「先 load 后 call」形态：`mov reg,[cell]` + 同基本块 ≤2 指令内 `call/jmp reg` 全 .text 命中 **79** 处（直接形 `call/jmp [cell]` **3838** 处）；负控换非 IAT 格子 0x7e1610..0x7e162c 与构造表头 0x812000..0x812040 均得 0/0。故 IAT 被两种形态同时消费，R271 的「四块虚表」判定无第二种解释空间；未取得项收敛为 (a) .detour 追加者、(b) DAT/影子区的计算访问、(d) 252 单元业务语义。
"""

ELED = """
**同轮勘误（关闭未取得 (c)）.** 补测「IAT 先 load 后 call」形态：全 .text 1 394 444 条指令中 `mov reg,[cell]` + 同基本块 ≤2 指令内 `call/jmp reg` 命中 **79** 处，直接形 `call/jmp [cell]` **3838** 处；负控（非 IAT 0x7e1610..0x7e162c、构造表头 0x812000..0x812040）均 0/0。⇒ IAT 两种消费形态并存，R271 四块虚表判定无替代解释；未取得项收敛为 (a)(b)(d)。
"""

def sha(p):
    return hashlib.sha256(open(p, 'rb').read()).hexdigest()

for key, (p, cr_expect, mode) in P.items():
    old = open(p, 'rb').read()
    assert old.count(b'\r') == cr_expect, (key, old.count(b'\r'))
    assert old.endswith(b'\n')
    body = {'r14': E14, 'lock': ELOCK, 'ledger': ELED}[key]
    bak = 'R17_LEAD_BASELINE/%s.before_r272_erratum_%s.bak' % (
        p.split('/')[-1], time.strftime('%Y%m%d_%H%M%S'))
    with open(bak, 'xb') as f:
        f.write(old)
    new = old + body.lstrip('\n').encode('utf-8')
    open(p, 'wb').write(new)
    rb = open(p, 'rb').read()
    assert rb.startswith(old)
    assert rb.count(b'\r') == cr_expect, (key, rb.count(b'\r'))
    print('%-50s CR=%d LF=%d bytes=%d' % (p, rb.count(b'\r'), rb.count(b'\n'), len(rb)))
print('OK all three errata appended, CR preserved')
