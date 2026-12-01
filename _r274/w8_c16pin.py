# -*- coding: utf-8 -*-
"""R274：把 R14_COMMON 新增节 315..318 钉入 check_disc.C16_FLOORS 并重钉 C16_FLOORS_SHA256。
前态：unpinned 4 = [315,316,317,318]（R273 新增 317 时未钉，本轮新增 318）。
正控：重算旧表（不含 315..318）的 sha 必须等于现钉值 e8ac15020ab89b0a…
"""
import os, hashlib, re, time
ROOT = '/home/t628/projects/ra2-campaign-forge'
G = ROOT + '/lead/next_re_20261117_r14/check_disc.py'
RC = ROOT + '/lead/next_re_20261117_r14/R14_COMMON.md'
BASE = ROOT + '/R17_LEAD_BASELINE'
NEW = [315, 316, 317, 318]
fails = []
def ck(n, c, d=''):
    if not c: fails.append(n)
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d != '' else ''))

txt = open(RC, 'rb').read().decode('utf-8')
ck('Q0 R14_COMMON CR=1081', open(RC,'rb').read().count(b'\r') == 1081)
secs = []; cur = None; buf = []
for l in txt.split('\n'):
    m = re.match(r'^## (2\.(\d+))\b', l)
    if m:
        if cur is not None: secs.append((cur, len('\n'.join(buf).encode('utf-8'))))
        cur = int(m.group(2)); buf = [l]
    elif cur is not None: buf.append(l)
if cur is not None: secs.append((cur, len('\n'.join(buf).encode('utf-8'))))
d = dict(secs)
print('[实测] R14 节数=%d 末四节=%s' % (len(secs), secs[-4:]))
ck('Q1 末节是 318', secs[-1][0] == 318, secs[-1])
ck('Q2 315..318 四节均已测到', all(k in d for k in NEW), [d.get(k) for k in NEW])
print('[实测] 315..318 字节数 = %s' % [(k, d[k]) for k in NEW])

b0 = open(G, 'rb').read(); s0 = b0.decode()
m = re.search(r'C16_FLOORS = \{(.*?)\n\}', s0, re.S)
tbl = {}
for ln in m.group(1).split('\n'):
    ln = ln.strip()
    if not ln: continue
    k, v = ln.split(':'); tbl[int(k)] = int(v.strip().rstrip(','))
pinned = re.search(r"C16_FLOORS_SHA256 = '([0-9a-f]{64})'", s0).group(1)
oldsha = hashlib.sha256('\n'.join('%d:%d' % (k, tbl[k]) for k in sorted(tbl)).encode()).hexdigest()
ck('Q3 正控：旧表重算 sha == 现钉值', oldsha == pinned, (oldsha[:16], pinned[:16]))
ck('Q4 前态 315..318 均未钉入', all(k not in tbl for k in NEW), sorted(k for k in NEW if k in tbl))
ck('Q5 前态最大 id = 314', max(tbl) == 314, max(tbl))

stamp = time.strftime('%Y%m%d_%H%M%S')
dst = '%s/check_disc.py.before_r274_C16_%s.bak' % (BASE, stamp)
fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
with os.fdopen(fd, 'wb') as f: f.write(b0)
ck('Q6 备份已独占创建', os.path.exists(dst), dst)

anchor = '    %d: %d,\n}' % (max(tbl), tbl[max(tbl)])
ck('Q7 锚点唯一', s0.count(anchor) == 1, s0.count(anchor))
add = ''.join('    %d: %d,\n' % (k, d[k]) for k in NEW)
s1 = s0.replace(anchor, '    %d: %d,\n%s}' % (max(tbl), tbl[max(tbl)], add))
m2 = re.search(r'C16_FLOORS = \{(.*?)\n\}', s1, re.S)
t2 = {}
for ln in m2.group(1).split('\n'):
    ln = ln.strip()
    if not ln: continue
    k, v = ln.split(':'); t2[int(k)] = int(v.strip().rstrip(','))
ck('Q8 新表 = 旧表 + 4 项且值一致', len(t2) == len(tbl) + 4 and all(t2[k] == d[k] for k in NEW), len(t2))
sha2 = hashlib.sha256('\n'.join('%d:%d' % (k, t2[k]) for k in sorted(t2)).encode()).hexdigest()
ck('Q9 C16_FLOORS_SHA256 旧值在文件中唯一', s1.count(pinned) == 1, s1.count(pinned))
s1 = s1.replace(pinned, sha2)
open(G, 'wb').write(s1.encode())
chk = open(G, 'rb').read().decode()
ck('Q10 写后回读含新 sha 与 4 个新 id', sha2 in chk and all(('    %d: %d,' % (k, d[k])) in chk for k in NEW))
print('[OK] C16 重钉完成 new_sha=%s pinned 项 = %d' % (sha2[:16], len(t2)))
if fails:
    print('[FAILS]', fails); raise SystemExit(1)
