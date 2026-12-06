import os, hashlib
BAK = 'R17_LEAD_BASELINE'
TS = '20261202T061500'
def sha(p): return hashlib.sha256(open(p, 'rb').read()).hexdigest()

OLD = 'C19 6de76442 / 531303 / R17_R131_FACTINDEX_V646'
NEW = 'C19 5625a249 / 539091 / R17_R131_FACTINDEX_V647'
OLD2 = 'C19 6de76442 / 531303'
NEW2 = 'C19 5625a249 / 539091'

targets = [
    ('lead/next_re_20261117_r14/R14_COMMON.md', 1081),
    ('lead/GOAL_THREE_TARGETS_20261018.md', 337),
    ('lead/LEAD_LOCK', 137),
    ('lead/next_re_20261117_r14/STATUS_BOARD.md', 0),
]
FACT_NOTE = ('；本轮同时完成 FACT_INDEX 升版 V646→V647（F60 追加 R290 组：0xa80228 = DynamicVectorClass<HouseClass*> 直证 + '
             '0x50c170 按名查索引 + 名字字段 +0x15ff4 共 21 字节 + 0x68ace9 索引链 + 模式 4 方向订正；'
             '539091 B / sha 5625a249；facts_floors 的 EXPECT_CUR / CUR_SHA256 / TOTAL_BYTES / MASTER_SHA256 与 gate_runner.LEDGER 与 '
             'FACT_INDEX_CURRENT.md 五处同步重钉，facts_floors.py exit 0（D0/D5/D6/D7/D8/D9/D10 全绿），'
             '并修复一处证据断链：缺失文件 lead/next_re_20261117_r14/_cards/R282-C-AUDIT.md 自发布副本恢复，D7 lost_items 43 / lost_uniq 16 复原）')

for p, cr in targets:
    d = open(p, 'rb').read()
    assert d.count(b'\r') == cr, (p, d.count(b'\r'))
    bak = os.path.join(BAK, os.path.basename(p) + '.r290fact2_' + TS + '.bak')
    if os.path.exists(bak):
        assert sha(bak) == sha(p), ('backup drift', p)
        print('BAK(existing) %s' % bak)
    else:
        with open(bak, 'xb') as f:
            f.write(d)
        print('BAK %s %d sha %s' % (bak, len(d), sha(p)[:16]))
    s = d.decode('utf8')
    n1 = s.count(OLD); n2 = s.count(OLD2)
    s = s.replace(OLD, NEW).replace(OLD2, NEW2)
    # append the FACT_INDEX note right after the门禁 sentence in the section we added this round
    anchor = 'C20 三路一致'
    cnt = 0
    out = []
    i = 0
    while True:
        j = s.find(anchor, i)
        if j < 0:
            out.append(s[i:]); break
        # only patch occurrences inside this round's new text (they are followed by 。or ；)
        out.append(s[i:j + len(anchor)])
        i = j + len(anchor)
        if FACT_NOTE not in s[max(0, j - 400):j + 400]:
            out.append(FACT_NOTE); cnt += 1
    s2 = ''.join(out)
    open(p, 'wb').write(s2.encode('utf8'))
    d2 = open(p, 'rb').read()
    print('%-56s cr=%d(ok=%s) lf=%d bytes=%d patched_old=%d/%d factnote=%d'
          % (p, d2.count(b'\r'), d2.count(b'\r') == cr, d2.count(b'\n'), len(d2), n1, n2, cnt))
    assert d2.count(b'\r') == cr
