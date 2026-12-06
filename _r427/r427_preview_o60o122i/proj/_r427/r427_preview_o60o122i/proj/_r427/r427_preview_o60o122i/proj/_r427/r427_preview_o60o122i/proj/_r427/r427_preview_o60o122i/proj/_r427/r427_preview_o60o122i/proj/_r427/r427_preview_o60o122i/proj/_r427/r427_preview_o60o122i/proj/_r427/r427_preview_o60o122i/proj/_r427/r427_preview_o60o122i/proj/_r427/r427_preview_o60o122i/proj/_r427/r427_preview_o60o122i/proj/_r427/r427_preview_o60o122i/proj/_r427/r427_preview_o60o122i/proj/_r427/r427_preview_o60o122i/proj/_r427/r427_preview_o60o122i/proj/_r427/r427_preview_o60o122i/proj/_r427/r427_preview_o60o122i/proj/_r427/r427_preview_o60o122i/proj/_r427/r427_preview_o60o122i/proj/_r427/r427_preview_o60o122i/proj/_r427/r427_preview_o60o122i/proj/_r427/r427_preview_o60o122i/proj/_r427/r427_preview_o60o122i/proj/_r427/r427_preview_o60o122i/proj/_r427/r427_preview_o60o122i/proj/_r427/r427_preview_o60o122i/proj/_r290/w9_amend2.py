import os, hashlib
BAK = 'R17_LEAD_BASELINE'
TS = '20261202T073000'
def sha(p): return hashlib.sha256(open(p, 'rb').read()).hexdigest()

AUD = ('；跨家族审计 #1070（deepseek-v4.1-flash，只读复核）判 P1/P2/P3/P5/P7 CONFIRMED、P4/P6 PARTIAL，主会话 '
       '_r290/m05_audit_recalc.py 15 项 PASS / 0 FAIL 逐条复算并采纳两条订正：'
       '① 0xa83d4c 的写站点由「4 处且无其它形态」改为「直接 mov 4 处 + 经 0x6cf240 的间接写 1 处」（0x67fa04 push 地址 → 0x6cf2a8 c7 07 00.. 写 0），'
       '另 0x67f802 / 0x67f9f3 两处为地址外传点；② +0x1ec 的类归属判据由「所属函数首条 RTTI 立即数写」（可证伪地误判，0x4f54a0 首条是 0x4f54cf 的成员子对象 0x7ea5a4）'
       '改为「宽度冲突 + call [reg+0x1ec] 间接调用形态」，据此把 0x4f56e5 归属 HouseClass；'
       '审计另指 0x6877f9 / 0x6878ab 的 jg 上界有 +1 越界读风险，复算判不可触发（0x50c170 只返 0..Count−1 或 −1 且 −1 已被 je 拦走）；'
       '0xa8b238「0 处 ==0 比较」的口径风险如实登记（存在 16 处与 ebx、16 处与 ebp 等寄存器 RHS 的比较），数字不改')

targets = [
    ('lead/next_re_20261117_r14/R14_COMMON.md', 1081, '## 2.358 · R290'),
    ('lead/GOAL_THREE_TARGETS_20261018.md', 337, '## §1411 · R290'),
    ('lead/LEAD_LOCK', 137, '## SN · R17 第 290 轮'),
    ('lead/next_re_20261117_r14/STATUS_BOARD.md', 0, '## R290（2026-12-02）'),
]
for p, cr, marker in targets:
    d = open(p, 'rb').read()
    assert d.count(b'\r') == cr, (p, d.count(b'\r'))
    bak = os.path.join(BAK, os.path.basename(p) + '.r290fact6_' + TS + '.bak')
    with open(bak, 'xb') as f:
        f.write(d)
    s = d.decode('utf8')
    k = s.find(marker); assert k >= 0, marker
    head, tail = s[:k], s[k:]
    n1 = tail.count('R17_R131_FACTINDEX_V647'); n2 = tail.count('5625a249'); n3 = tail.count('539091')
    tail = tail.replace('R17_R131_FACTINDEX_V647', 'R17_R131_FACTINDEX_V648')
    tail = tail.replace('5625a249', '660ae46a').replace('539091', '541185')
    touched = 0
    if '审计 #1070' not in tail:
        j = tail.rfind('；')
        # 追加到本轮 FACT_INDEX 那一行的末尾
        a = tail.find('本轮同时完成 FACT_INDEX 升版')
        assert a >= 0, 'FACT line missing'
        b = tail.find('\n', a)
        assert b > a
        tail = tail[:b] + AUD + tail[b:]
        touched = 1
    open(p, 'wb').write((head + tail).encode('utf8'))
    d2 = open(p, 'rb').read()
    print('%-56s cr=%d(ok=%s) lf=%d bytes=%d V648=%d sha8=%d bytesN=%d audit=%d'
          % (p, d2.count(b'\r'), d2.count(b'\r') == cr, d2.count(b'\n'), len(d2),
             (head + tail).count('R17_R131_FACTINDEX_V648'), (head + tail).count('660ae46a'),
             (head + tail).count('541185'), touched))
    assert d2.count(b'\r') == cr
print()
for p, cr, marker in targets:
    s = open(p, encoding='utf8').read()
    tail = s[s.find(marker):]
    print('%-56s tail V647=%d V648=%d 539091=%d 541185=%d audit1070=%d'
          % (p, tail.count('V647'), tail.count('V648'), tail.count('539091'), tail.count('541185'),
             tail.count('#1070')))
