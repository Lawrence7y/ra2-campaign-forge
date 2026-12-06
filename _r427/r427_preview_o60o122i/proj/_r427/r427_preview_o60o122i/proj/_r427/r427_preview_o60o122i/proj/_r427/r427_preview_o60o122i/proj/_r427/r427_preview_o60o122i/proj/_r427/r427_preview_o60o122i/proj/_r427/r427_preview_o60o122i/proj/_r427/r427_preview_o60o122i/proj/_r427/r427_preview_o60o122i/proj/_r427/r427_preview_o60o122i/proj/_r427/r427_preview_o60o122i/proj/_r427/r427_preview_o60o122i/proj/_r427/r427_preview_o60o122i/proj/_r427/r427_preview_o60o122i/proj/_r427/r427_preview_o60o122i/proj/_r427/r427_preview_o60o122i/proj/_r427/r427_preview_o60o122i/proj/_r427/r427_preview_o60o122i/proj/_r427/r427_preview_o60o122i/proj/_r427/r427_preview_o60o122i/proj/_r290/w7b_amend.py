import os, hashlib
BAK = 'R17_LEAD_BASELINE'
TS = '20261202T063000'
def sha(p): return hashlib.sha256(open(p, 'rb').read()).hexdigest()

OLD = 'C19 6de76442 / 531303 / R17_R131_FACTINDEX_V646'
NEW = 'C19 5625a249 / 539091 / R17_R131_FACTINDEX_V647'

FACT_NOTE = ('；本轮同时完成 FACT_INDEX 升版 V646→V647（F60 追加 R290 组：0xa80228 = DynamicVectorClass<HouseClass*> 直证 + '
             '0x50c170 按名查索引 + HouseClass 名字字段 +0x15ff4 共 21 字节 + 0x68ace9 索引链 + 模式 4 分支方向订正；'
             '新台账 539091 B / sha 5625a249；facts_floors 的 EXPECT_CUR / CUR_SHA256 / TOTAL_BYTES / MASTER_SHA256、'
             'gate_runner.LEDGER、FACT_INDEX_CURRENT.md 五处同步重钉，facts_floors.py exit 0（D0/D5/D6/D7/D8/D9/D10 全绿）；'
             '并修复一处证据断链：缺文件 lead/next_re_20261117_r14/_cards/R282-C-AUDIT.md 自发布副本恢复，D7 lost_items 43 / lost_uniq 16 复原）')

# (path, cr, marker of THIS round's section)
targets = [
    ('lead/next_re_20261117_r14/R14_COMMON.md', 1081, '## 2.358 · R290'),
    ('lead/GOAL_THREE_TARGETS_20261018.md', 337, '## §1411 · R290'),
    ('lead/LEAD_LOCK', 137, '## SN · R17 第 290 轮'),
    ('lead/next_re_20261117_r14/STATUS_BOARD.md', 0, '## R290（2026-12-02）'),
]

for p, cr, marker in targets:
    d = open(p, 'rb').read()
    assert d.count(b'\r') == cr, (p, d.count(b'\r'))
    bak = os.path.join(BAK, os.path.basename(p) + '.r290fact3_' + TS + '.bak')
    with open(bak, 'xb') as f:
        f.write(d)
    s = d.decode('utf8')
    k = s.find(marker)
    assert k >= 0, marker
    head, tail = s[:k], s[k:]
    n_old = tail.count(OLD)
    tail = tail.replace(OLD, NEW)
    n_anchor = 0
    if FACT_NOTE not in tail:
        # 放到本轮小节里「门禁」那句之后：本轮小节内最后一个 'C20 三路一致' 之后
        j = tail.rfind('C20 三路一致')
        assert j >= 0, 'anchor missing in round section'
        j += len('C20 三路一致')
        tail = tail[:j] + FACT_NOTE + tail[j:]
        n_anchor = 1
    s2 = head + tail
    open(p, 'wb').write(s2.encode('utf8'))
    d2 = open(p, 'rb').read()
    print('%-56s bak=%s cr=%d(ok=%s) lf=%d bytes=%d +%d patched_C19=%d note=%d'
          % (p, sha(bak)[:16], d2.count(b'\r'), d2.count(b'\r') == cr,
             d2.count(b'\n'), len(d2), len(d2) - len(d), n_old, n_anchor))
    assert d2.count(b'\r') == cr
    assert d2.startswith(head.encode('utf8'))

print()
for p, cr, marker in targets:
    s = open(p, encoding='utf8').read()
    k = s.find(marker); tail = s[k:]
    print('%-56s in-section OLD=%d NEW=%d note=%d  whole-file OLD=%d'
          % (p, tail.count(OLD), tail.count(NEW), tail.count('本轮同时完成 FACT_INDEX 升版'),
             s.count(OLD)))
