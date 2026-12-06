# -*- coding: utf-8 -*-
"""R278: 重钉 facts_floors.py / gate_runner.py / FACT_INDEX_CURRENT.md 到 V640。
正控：用旧 CUR/TOTAL 复算必须等于旧 MASTER_SHA256（先 PASS 再改）。"""
import hashlib, os, ast, json, time, sys
ROOT = '/home/t628/projects/ra2-campaign-forge'
TIER = ROOT + '/lead/next_re_20261117_r14'
BASE = ROOT + '/R17_LEAD_BASELINE'
FF = ROOT + '/_r160/facts_floors.py'
GR = ROOT + '/_r161/gate_runner.py'
PT = TIER + '/FACT_INDEX_CURRENT.md'
NEWD = 'R17_R131_FACTINDEX_V640'
OLDD = 'R17_R131_FACTINDEX_V639'
TSV = TIER + '/' + NEWD + '/FACT_INDEX.tsv'
OLDSHA = 'a45e524185d5aa8bf083f33657bf9341197b8ae474faa46dab860213de957f44'
fails = []
def ck(n, c, d=''):
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d != '' else ''))
    if not c: fails.append(n)
def bak(path, tag):
    b = open(path, 'rb').read()
    dst = '%s/%s.before_r278_%s_%s.bak' % (BASE, os.path.basename(path), tag,
                                           time.strftime('%Y%m%d_%H%M%S'))
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, 'wb') as f:
        f.write(b)
    return b, dst
raw = open(TSV, 'rb').read()
newsha = hashlib.sha256(raw).hexdigest()
print('新 V640 sha=%s bytes=%d CR=%d' % (newsha, len(raw), raw.count(b'\r')))
ck('P1 V640 CR=0 且字节数 > V639', raw.count(b'\r') == 0 and len(raw) > 491832, len(raw))
src = open(FF, encoding='utf-8').read()
tree = ast.parse(src)
G = {}
for node in tree.body:
    if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
        nm = node.targets[0].id
        if nm in ('GRADES', 'FLOORS', 'EVID', 'EVIDB', 'LOST', 'ITEMS', 'UNIQ',
                  'LOST_ITEMS', 'LOST_UNIQ', 'CUR_SHA256', 'TOTAL_BYTES', 'MASTER_SHA256'):
            try: G[nm] = ast.literal_eval(node.value)
            except Exception as e: print('  skip', nm, e)
ck('P2 AST 取到 12 个常量', len(G) == 12, sorted(G))
def canon_g(d): return '\n'.join("    '%s': '%s'," % (k, d[k]) for k in sorted(d))
def canon_f(d): return '\n'.join("    '%s': (%d, %d)," % (k, d[k][0], d[k][1]) for k in sorted(d))
def canon_e(d): return '\n'.join("    '%s': [%s]," % (k, ', '.join("'%s'" % x for x in d[k])) for k in sorted(d))
def canon_eb(d): return '\n'.join("    '%s': %d," % (k, d[k]) for k in sorted(d))
def canon_l(d): return '\n'.join("    '%s': %d," % (k, d[k]) for k in sorted(d))
def master_of(cur, tot):
    return hashlib.sha256(('\n'.join([cur, str(tot), canon_g(G['GRADES']), canon_f(G['FLOORS']),
                                      canon_e(G['EVID']), canon_eb(G['EVIDB']), canon_l(G['LOST']),
                                      str(G['ITEMS']), str(G['UNIQ']), str(G['LOST_ITEMS']),
                                      str(G['LOST_UNIQ'])])).encode()).hexdigest()
m_new = master_of(newsha, len(raw))
m_old = master_of(G['CUR_SHA256'], G['TOTAL_BYTES'])
ck('P3 正控：旧 CUR/TOTAL 复算 == 旧 MASTER', m_old == G['MASTER_SHA256'], (m_old[:16], G['MASTER_SHA256'][:16]))
ck('P4 新 MASTER != 旧 MASTER', m_new != G['MASTER_SHA256'], m_new[:16])
ck('P4b 现钉 CUR 仍是 V639 的 sha', G['CUR_SHA256'] == OLDSHA, G['CUR_SHA256'][:16])
if fails:
    print('[ABORT-before-write]', fails); sys.exit(1)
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
ck('P6b 回读含新 4 值', newsha in chk and ('TOTAL_BYTES = %d' % len(raw)) in chk and NEWD in chk and m_new in chk)
b, dst = bak(GR, 'GR')
ck('P7 GR 备份已独占创建', os.path.exists(dst), dst)
s = b.decode()
old = "LEDGER = os.path.join(TIER, '%s', 'FACT_INDEX.tsv')" % OLDD
ck('P8 gate_runner 旧 LEDGER 命中 1 次', s.count(old) == 1, s.count(old))
s = s.replace(old, "LEDGER = os.path.join(TIER, '%s', 'FACT_INDEX.tsv')" % NEWD)
open(GR, 'wb').write(s.encode())
ck('P8b 回读 GR 含 V640', NEWD in open(GR, encoding='utf-8').read())
b, dst = bak(PT, 'PT')
ck('P9 指针 CR=0', b.count(b'\r') == 0, b.count(b'\r'))
t = b.decode('utf-8')
ck('P10 旧指针含 V639 两次', t.count(OLDD) == 2, t.count(OLDD))
t = t.replace(OLDD, NEWD)
ck('P11 sha 旧值命中 1 次', t.count('| sha256 | %s |' % OLDSHA) == 1, t.count('| sha256 | %s |' % OLDSHA))
t = t.replace('| sha256 | %s |' % OLDSHA, '| sha256 | %s |' % newsha)
ck('P12 字节数旧值命中 1 次', t.count('| 字节数 | 491832 |') == 1)
t = t.replace('| 字节数 | 491832 |', '| 字节数 | %d |' % len(raw))
marker = '| 声明轮次 | R277（V639（'
ck('P13 声明轮次锚点唯一', t.count(marker) == 1, t.count(marker))
NEWTXT = ('| 声明轮次 | R278（V640（F58 追加 R278 组：否证 R277 的三批计数 skipdata 重跑主张'
          '（R272 m15 循环形态 1394444 条与记载逐位相同 ⇒ 历史靠 pos+=1 重同步；装表 4951 / 4951+十进制 5724 / 权威含负位移 5729、'
          '槽 READ 6491 / WRITE 2521 / 体外 2201 站点 327 槽 83 单元、IAT 直接形 3838 / 两指令形 79 —— 满覆盖复算全部逐位相同）；'
          '装表解析第三处缺口为负位移 5 条（0x4a8648 / 0x4a864f / 0x4a8660 / 0x4a86ab / 0x656a41）；'
          'xyr 0x10026000 在真实 CFG 下可达（18568 条闭包）但本样本因条目数组为空不执行；'
          'xwis 消费链 46 节点从 PE entry 可达（29863 条闭包，否证「无静态路径」）；'
          'skipdata 与 detail 并用访问 operands 抛 CsError；分块口径固定 64KB（单次全段 1392592 / 4096 1394073））；'
          '历史：R277（V639（')
t = t.replace(marker, NEWTXT)
rb = t.encode('utf-8')
open(PT, 'wb').write(rb)
bk = open(PT, 'rb').read()
ck('P14 回读 CR=0 且含 V640/sha/字节数',
   bk.count(b'\r') == 0 and NEWD in bk.decode('utf-8') and newsha in bk.decode('utf-8') and
   ('| 字节数 | %d |' % len(raw)) in bk.decode('utf-8'))
json.dump(dict(newsha=newsha, bytes=len(raw), master=m_new, old_master=G['MASTER_SHA256'],
               old_cur=G['CUR_SHA256'], old_bytes=G['TOTAL_BYTES']),
          open(ROOT + '/_r278/w4_repin.json', 'w'), indent=1)
print('[OK] new_master=%s' % m_new[:16])
print('FAILS', fails)
if fails: sys.exit(1)
