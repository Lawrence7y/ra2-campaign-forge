# -*- coding: utf-8 -*-
"""R276: 重钉 facts_floors.py / gate_runner.py / FACT_INDEX_CURRENT.md 到 V638。
正控：用旧 CUR/TOTAL 复算必须等于旧 MASTER_SHA256（先 PASS 再改）。"""
import hashlib, os, ast, json, time, sys

ROOT = '/home/t628/projects/ra2-campaign-forge'
TIER = ROOT + '/lead/next_re_20261117_r14'
BASE = ROOT + '/R17_LEAD_BASELINE'
FF = ROOT + '/_r160/facts_floors.py'
GR = ROOT + '/_r161/gate_runner.py'
PT = TIER + '/FACT_INDEX_CURRENT.md'
NEWD = 'R17_R131_FACTINDEX_V638'
OLDD = 'R17_R131_FACTINDEX_V637'
TSV = TIER + '/' + NEWD + '/FACT_INDEX.tsv'
fails = []


def ck(n, c, d=''):
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d != '' else ''))
    if not c:
        fails.append(n)


def bak(path, tag):
    b = open(path, 'rb').read()
    dst = '%s/%s.before_r276_%s_%s.bak' % (BASE, os.path.basename(path), tag,
                                           time.strftime('%Y%m%d_%H%M%S'))
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, 'wb') as f:
        f.write(b)
    return b, dst


raw = open(TSV, 'rb').read()
newsha = hashlib.sha256(raw).hexdigest()
print('新 V638 sha=%s bytes=%d CR=%d' % (newsha, len(raw), raw.count(b'\r')))
ck('P1 V638 CR=0 且字节数 > V637', raw.count(b'\r') == 0 and len(raw) > 474761, len(raw))

src = open(FF, encoding='utf-8').read()
tree = ast.parse(src)
G = {}
for node in tree.body:
    if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
        nm = node.targets[0].id
        if nm in ('GRADES', 'FLOORS', 'EVID', 'EVIDB', 'LOST', 'ITEMS', 'UNIQ',
                  'LOST_ITEMS', 'LOST_UNIQ', 'CUR_SHA256', 'TOTAL_BYTES', 'MASTER_SHA256'):
            try:
                G[nm] = ast.literal_eval(node.value)
            except Exception as e:
                print('  skip', nm, e)
ck('P2 AST 取到 12 个常量', len(G) == 12, sorted(G))


def canon_g(d):
    return '\n'.join("    '%s': '%s'," % (k, d[k]) for k in sorted(d))


def canon_f(d):
    return '\n'.join("    '%s': (%d, %d)," % (k, d[k][0], d[k][1]) for k in sorted(d))


def canon_e(d):
    return '\n'.join("    '%s': [%s]," % (k, ', '.join("'%s'" % x for x in d[k])) for k in sorted(d))


def canon_eb(d):
    return '\n'.join("    '%s': %d," % (k, d[k]) for k in sorted(d))


def canon_l(d):
    return '\n'.join("    '%s': %d," % (k, d[k]) for k in sorted(d))


def master_of(cur, tot):
    return hashlib.sha256(('\n'.join([cur, str(tot), canon_g(G['GRADES']), canon_f(G['FLOORS']),
                                      canon_e(G['EVID']), canon_eb(G['EVIDB']), canon_l(G['LOST']),
                                      str(G['ITEMS']), str(G['UNIQ']), str(G['LOST_ITEMS']),
                                      str(G['LOST_UNIQ'])])).encode()).hexdigest()


m_new = master_of(newsha, len(raw))
m_old = master_of(G['CUR_SHA256'], G['TOTAL_BYTES'])
ck('P3 正控：旧 CUR/TOTAL 复算 == 旧 MASTER', m_old == G['MASTER_SHA256'],
   (m_old[:16], G['MASTER_SHA256'][:16]))
ck('P4 新 MASTER != 旧 MASTER', m_new != G['MASTER_SHA256'], m_new[:16])
ck('P4b 现钉 CUR 仍是 V637 的 sha', G['CUR_SHA256'] ==
   '36f9c1699c30db919e57f76527d7a9fdec3586a22df24737c04185c269a5fd7c', G['CUR_SHA256'][:16])
if fails:
    print('[ABORT-before-write]', fails)
    sys.exit(1)

b, dst = bak(FF, 'FF')
ck('P5 FF 备份已独占创建', os.path.exists(dst), dst)
s = b.decode()
reps = [("EXPECT_CUR = os.path.join(TIER, '%s', 'FACT_INDEX.tsv')" % OLDD,
         "EXPECT_CUR = os.path.join(TIER, '%s', 'FACT_INDEX.tsv')" % NEWD),
        ("CUR_SHA256 = '%s'" % G['CUR_SHA256'], "CUR_SHA256 = '%s'" % newsha),
        ('TOTAL_BYTES = %d' % G['TOTAL_BYTES'], 'TOTAL_BYTES = %d' % len(raw)),
        ("MASTER_SHA256 = '%s'" % G['MASTER_SHA256'], "MASTER_SHA256 = '%s'" % m_new)]
for old, new in reps:
    ck('P6 命中 1 次 : %s' % old[:44], s.count(old) == 1, s.count(old))
    s = s.replace(old, new)
open(FF, 'wb').write(s.encode())
chk = open(FF, 'rb').read().decode()
ck('P6b 回读含新 4 值', newsha in chk and ('TOTAL_BYTES = %d' % len(raw)) in chk and
   NEWD in chk and m_new in chk)

b, dst = bak(GR, 'GR')
ck('P7 GR 备份已独占创建', os.path.exists(dst), dst)
s = b.decode()
old = "LEDGER = os.path.join(TIER, '%s', 'FACT_INDEX.tsv')" % OLDD
ck('P8 gate_runner 旧 LEDGER 命中 1 次', s.count(old) == 1, s.count(old))
s = s.replace(old, "LEDGER = os.path.join(TIER, '%s', 'FACT_INDEX.tsv')" % NEWD)
open(GR, 'wb').write(s.encode())
ck('P8b 回读 GR 含 V638', NEWD in open(GR, encoding='utf-8').read())

# ---- pointer file ----
b, dst = bak(PT, 'PT')
ck('P9 指针 CR=0', b.count(b'\r') == 0, b.count(b'\r'))
t = b.decode('utf-8')
ck('P10 旧指针含 V637 两次', t.count(OLDD) == 2, t.count(OLDD))
t = t.replace(OLDD, NEWD)
ck('P11 sha 旧值命中 1 次',
   t.count('| sha256 | 36f9c1699c30db919e57f76527d7a9fdec3586a22df24737c04185c269a5fd7c |') == 1)
t = t.replace('| sha256 | 36f9c1699c30db919e57f76527d7a9fdec3586a22df24737c04185c269a5fd7c |',
              '| sha256 | %s |' % newsha)
ck('P12 字节数旧值命中 1 次', t.count('| 字节数 | 474761 |') == 1)
t = t.replace('| 字节数 | 474761 |', '| 字节数 | %d |' % len(raw))
marker = '| 声明轮次 | R275（V637（F58 追加 R275 组'
ck('P13 声明轮次锚点唯一', t.count(marker) == 1, t.count(marker))
t = t.replace(marker, '| 声明轮次 | R276（V638（F58 追加 R276 组：.detour 描述符 16 dword 全解'
                      '（[+0x10]/[+0x14] = RVA 0x40f0e0/0x140 → VA 0x80f0e0 的 16 条 IMAGE_IMPORT_DESCRIPTOR 原表副本、'
                      '[+0x20]/[+0x24] = PE DD[12] IAT 的 RVA/Size、[+0x08] = .detour+0x25c0 新导入表 17x20、'
                      '[+0x28] = .detour RVA、[+0x2c] = 嵌套 MZ 的 e_lfanew、[+0x04] 仍未定性）；'
                      '载荷 372 条自相对 dword = 339 条 ILT 槽 + 33 条描述符表字段（无剩余）；'
                      'COL+4 = RTTI mdisp（主视图 954 / 次视图 260，次视图虚函数数按接口恒定 260/260）；'
                      '装表位移律修正（R275 正则丢失十进制位移 773 条，装表 4951→5724，多 COL root-reg 284 组 0 违例）；'
                      'symbols.json col_va 降级 860/954 并新发现 12 条 Locomotion 主视图登记缺失）；历史：R275（V637（F58 追加 R275 组')
rb = t.encode('utf-8')
open(PT, 'wb').write(rb)
bk = open(PT, 'rb').read()
ck('P14 回读 CR=0 且含 V638/sha/字节数',
   bk.count(b'\r') == 0 and NEWD in bk.decode('utf-8') and newsha in bk.decode('utf-8') and
   ('| 字节数 | %d |' % len(raw)) in bk.decode('utf-8'))
json.dump(dict(newsha=newsha, bytes=len(raw), master=m_new, old_master=G['MASTER_SHA256'],
               old_cur=G['CUR_SHA256'], old_bytes=G['TOTAL_BYTES']),
          open(ROOT + '/_r276/w_repin.json', 'w'), indent=1)
print('[OK] new_master=%s' % m_new[:16])
print('FAILS', fails)
if fails:
    sys.exit(1)
