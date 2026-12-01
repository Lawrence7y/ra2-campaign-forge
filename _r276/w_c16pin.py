# -*- coding: utf-8 -*-
"""R276: 把 R14_COMMON 新节 320 钉入 check_disc.C16_FLOORS 并重钉 C16_FLOORS_SHA256。
正控：重算旧表 sha 必须等于现钉值。"""
import os, hashlib, re, time, sys

ROOT = '/home/t628/projects/ra2-campaign-forge'
G = ROOT + '/lead/next_re_20261117_r14/check_disc.py'
RC = ROOT + '/lead/next_re_20261117_r14/R14_COMMON.md'
BASE = ROOT + '/R17_LEAD_BASELINE'
NEW = [320]
fails = []


def ck(n, c, d=''):
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d != '' else ''))
    if not c:
        fails.append(n)


txt = open(RC, 'rb').read().decode('utf-8')
ck('Q0 R14_COMMON CR=1081', open(RC, 'rb').read().count(b'\r') == 1081)
secs = []
cur = None
buf = []
for l in txt.split('\n'):
    m = re.match(r'^## (2\.(\d+))\b', l)
    if m:
        if cur is not None:
            secs.append((cur, len('\n'.join(buf).encode('utf-8'))))
        cur = int(m.group(2))
        buf = [l]
    elif cur is not None:
        buf.append(l)
if cur is not None:
    secs.append((cur, len('\n'.join(buf).encode('utf-8'))))
d = dict(secs)
print('[实测] R14 节数=%d 末三节=%s' % (len(secs), secs[-3:]))
ck('Q1 末节是 320', secs[-1][0] == 320, secs[-1])
ck('Q2 320 已测到', 320 in d, d.get(320))
b0 = open(G, 'rb').read()
s0 = b0.decode()
m = re.search(r'C16_FLOORS = \{(.*?)\n\}', s0, re.S)
tbl = {}
for ln in m.group(1).split('\n'):
    ln = ln.strip()
    if not ln:
        continue
    k, v = ln.split(':')
    tbl[int(k)] = int(v.strip().rstrip(','))
pinned = re.search(r"C16_FLOORS_SHA256 = '([0-9a-f]{64})'", s0).group(1)
oldsha = hashlib.sha256('\n'.join('%d:%d' % (k, tbl[k]) for k in sorted(tbl)).encode()).hexdigest()
ck('Q3 正控：旧表重算 sha == 现钉值', oldsha == pinned, (oldsha[:16], pinned[:16]))
ck('Q4 320 未钉入', 320 not in tbl)
ck('Q5 前态最大 id = 319', max(tbl) == 319, max(tbl))
print('[实测] 现钉节数 %d，320 字节数 %d' % (len(tbl), d[320]))
if fails:
    print('[ABORT]', fails)
    raise SystemExit(1)
stamp = time.strftime('%Y%m%d_%H%M%S')
dst = '%s/check_disc.py.before_r276_C16_%s.bak' % (BASE, stamp)
fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
with os.fdopen(fd, 'wb') as f:
    f.write(b0)
ck('Q6 备份已独占创建', os.path.exists(dst), dst)
anchor = '    %d: %d,\n}' % (max(tbl), tbl[max(tbl)])
ck('Q7 锚点唯一', s0.count(anchor) == 1, s0.count(anchor))
add = ''.join('    %d: %d,\n' % (k, d[k]) for k in NEW)
s1 = s0.replace(anchor, '    %d: %d,\n%s}' % (max(tbl), tbl[max(tbl)], add))
m2 = re.search(r'C16_FLOORS = \{(.*?)\n\}', s1, re.S)
t2 = {}
for ln in m2.group(1).split('\n'):
    ln = ln.strip()
    if not ln:
        continue
    k, v = ln.split(':')
    t2[int(k)] = int(v.strip().rstrip(','))
ck('Q8 新表 = 旧表 + 1 项且值一致', len(t2) == len(tbl) + 1 and all(t2[k] == d[k] for k in NEW), len(t2))
sha2 = hashlib.sha256('\n'.join('%d:%d' % (k, t2[k]) for k in sorted(t2)).encode()).hexdigest()
ck('Q9 旧 sha 在文件中唯一', s1.count(pinned) == 1, s1.count(pinned))
s1 = s1.replace(pinned, sha2)
open(G, 'wb').write(s1.encode())
chk = open(G, 'rb').read().decode()
ck('Q10 回读含新 sha 与新 id', sha2 in chk and ('    %d: %d,' % (320, d[320])) in chk)
print('[OK] C16 重钉 new_sha=%s pinned 项 = %d' % (sha2[:16], len(t2)))
if fails:
    sys.exit(1)
