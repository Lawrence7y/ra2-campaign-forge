# -*- coding: utf-8 -*-
"""R274：FACT_INDEX 门禁重钉 V634 -> V636（R273 升指针到 V635 时未重钉，本轮一并补钉）。
顺序：版本目录已写(V635/V636) -> 指针已改(V636) -> 现在改 facts_floors.py / gate_runner.py。
"""
import hashlib, os, ast, json, time

ROOT = '/home/t628/projects/ra2-campaign-forge'
TIER = ROOT + '/lead/next_re_20261117_r14'
BASE = ROOT + '/R17_LEAD_BASELINE'
FF = ROOT + '/_r160/facts_floors.py'
GR = ROOT + '/_r161/gate_runner.py'
PT = TIER + '/FACT_INDEX_CURRENT.md'
NEWD = 'R17_R131_FACTINDEX_V636'
OLDD = 'R17_R131_FACTINDEX_V634'
TSV = TIER + '/' + NEWD + '/FACT_INDEX.tsv'
raw = open(TSV, 'rb').read()
newsha = hashlib.sha256(raw).hexdigest()
fails = []
def ck(n, c, d=''):
    if not c: fails.append(n)
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d != '' else ''))
def bak(path, tag):
    b = open(path, 'rb').read()
    stamp = time.strftime('%Y%m%d_%H%M%S')
    dst = '%s/%s.before_r274_%s_%s.bak' % (BASE, os.path.basename(path), tag, stamp)
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, 'wb') as f: f.write(b)
    return b, dst

print('新 V636 sha=%s bytes=%d CR=%d' % (newsha, len(raw), raw.count(b'\r')))
ck('P1 V636 CR=0 且字节数 > V634 的 460011', raw.count(b'\r') == 0 and len(raw) > 460011, len(raw))

src = open(FF, encoding='utf-8').read()
tree = ast.parse(src)
G = {}
for node in tree.body:
    if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
        nm = node.targets[0].id
        if nm in ('GRADES','FLOORS','EVID','EVIDB','LOST','ITEMS','UNIQ','LOST_ITEMS','LOST_UNIQ',
                  'CUR_SHA256','TOTAL_BYTES','MASTER_SHA256'):
            try: G[nm] = ast.literal_eval(node.value)
            except Exception as e: print('  skip', nm, e)
ck('P2 AST 取到 12 个常量', len(G) == 12, sorted(G))

def canon_g(d):  return '\n'.join("    '%s': '%s'," % (k, d[k]) for k in sorted(d))
def canon_f(d):  return '\n'.join("    '%s': (%d, %d)," % (k, d[k][0], d[k][1]) for k in sorted(d))
def canon_e(d):  return '\n'.join("    '%s': [%s]," % (k, ', '.join("'%s'" % x for x in d[k])) for k in sorted(d))
def canon_l(d):  return '\n'.join("    '%s': %d," % (k, d[k]) for k in sorted(d))
def master_of(cur, tot):
    return hashlib.sha256(('\n'.join([cur, str(tot), canon_g(G['GRADES']), canon_f(G['FLOORS']),
        canon_e(G['EVID']), canon_l(G['EVIDB']), canon_l(G['LOST']), str(G['ITEMS']),
        str(G['UNIQ']), str(G['LOST_ITEMS']), str(G['LOST_UNIQ'])])).encode()).hexdigest()

m_new = master_of(newsha, len(raw))
m_old = master_of(G['CUR_SHA256'], G['TOTAL_BYTES'])
ck('P3 正控：用旧 CUR_SHA256/TOTAL_BYTES 复算 == 旧 MASTER_SHA256', m_old == G['MASTER_SHA256'], (m_old[:16], G['MASTER_SHA256'][:16]))
ck('P4 新 MASTER != 旧 MASTER', m_new != G['MASTER_SHA256'], m_new[:16])
if fails:
    print('[ABORT-before-write]', fails); raise SystemExit(1)

b, dst = bak(FF, 'FF')
ck('P5 FF 备份已独占创建', os.path.exists(dst), dst)
s = b.decode()
reps = [("EXPECT_CUR = os.path.join(TIER, '%s', 'FACT_INDEX.tsv')" % OLDD,
         "EXPECT_CUR = os.path.join(TIER, '%s', 'FACT_INDEX.tsv')" % NEWD),
        ("CUR_SHA256 = '%s'" % G['CUR_SHA256'], "CUR_SHA256 = '%s'" % newsha),
        ('TOTAL_BYTES = %d' % G['TOTAL_BYTES'], 'TOTAL_BYTES = %d' % len(raw)),
        ("MASTER_SHA256 = '%s'" % G['MASTER_SHA256'], "MASTER_SHA256 = '%s'" % m_new)]
for old, new in reps:
    ck('P6 facts_floors 旧值命中 1 次 : %s' % old[:40], s.count(old) == 1, s.count(old))
    s = s.replace(old, new)
open(FF, 'wb').write(s.encode())
chk = open(FF, 'rb').read().decode()
ck('P6b 写后回读包含新 4 值', newsha in chk and ('TOTAL_BYTES = %d' % len(raw)) in chk and NEWD in chk and m_new in chk)

b, dst = bak(GR, 'GR')
ck('P7 GR 备份已独占创建', os.path.exists(dst), dst)
s = b.decode()
old = "LEDGER = os.path.join(TIER, '%s', 'FACT_INDEX.tsv')" % OLDD
ck('P8 gate_runner 旧 LEDGER 命中 1 次', s.count(old) == 1, s.count(old))
s = s.replace(old, "LEDGER = os.path.join(TIER, '%s', 'FACT_INDEX.tsv')" % NEWD)
open(GR, 'wb').write(s.encode())
ck('P8b 写后回读 GR 含 V636', NEWD in open(GR, encoding='utf-8').read())

json.dump(dict(newsha=newsha, bytes=len(raw), master=m_new, old_master=G['MASTER_SHA256'],
               old_cur=G['CUR_SHA256'], old_bytes=G['TOTAL_BYTES']),
          open(ROOT + '/_r274/w7.json', 'w'), indent=1)
print('[OK] 重钉完成 new_master=%s' % m_new[:16])
