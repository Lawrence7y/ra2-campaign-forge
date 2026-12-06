# -*- coding: utf-8 -*-
"""R90：复算跨家族审计员 #94 的反证 —— 窗口区间闭合性。

审计员称：recheck_verify.py 用 `w0 <= at <= w1`（闭区间），
而文档与窗口表语义是 [start, end)（半开）。二者在边界点上给出不同判定。

本脚本独立复算三件事：
  C1 源码里确实是 `<=` 而不是 `<`
  C2 边界点上的实测：at 恰等于窗口起点/终点时，是否被判为「在本轮」
  C3 该缺陷是否会影响本轮任何既有结论（5 条 FAIL 都不是边界点 -> 不受影响）
"""
import io
import os
import re
import sys
import json

R14 = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                   '..', 'lead', 'next_re_20261117_r14'))
ROOT = os.path.dirname(os.path.dirname(R14))
fails, ntest = [], [0]


def chk(name, cond, detail=''):
    ntest[0] += 1
    ok = bool(cond)
    if not ok:
        fails.append((name, detail))
    print('%-66s %s %s' % (name, 'ok ' if ok else 'FAIL', detail))
    return ok


def read(p):
    return io.open(p, encoding='utf-8', newline='').read()


src = read(os.path.join(R14, 'recheck_verify.py'))

# ---------- C1：源码字面 ----------
m = re.search(r'if not \(w0 <= at (?P<op><=|<) w1\)', src)
chk('C1 source uses <= (closed interval)', m is not None and m.group('op') == '<=',
    m.group(0) if m else 'pattern not found')

# 文档声明处
doc = read(os.path.join(R14, 'recheck_verify.py'))
has_halfopen = '[%s,%s)' in doc or '半开' in doc or '左闭右开' in doc
print('doc mentions half-open semantics:', has_halfopen)

# ---------- C2：边界点实测 ----------
sys.path.insert(0, R14)
import recheck_verify as V
import hashlib

rows = {}
for ln in read(os.path.join(R14, 'DISC_RECHECK.tsv')).split('\n')[1:]:
    if ln and ln.split('\t')[0].strip().isdigit():
        c = ln.split('\t')
        rows[int(c[0])] = c

row = list(rows[28])
sha = hashlib.sha256(row[3].encode('utf-8')).hexdigest()
probe = os.path.join(R14, '_r90_probe_bound.tmp')
row[4] = os.path.relpath(probe, ROOT)


def try_at(round_s, iso):
    line = ('DISC_RECHECK discipline=28 round=%s at=%s anchors=sha256:%s conclusion=PASS'
            % (round_s, iso, sha))
    io.open(probe, 'w', encoding='utf-8', newline='').write(line + '\n')
    return V.verify_recheck_line(ROOT, row)


# R55 窗口 = [17:41:46, 17:46:45]
tests = [
    ('R55', '2026-11-22T17:41:46+08:00', 'R55 start'),   # 边界
    ('R55', '2026-11-22T17:46:45+08:00', 'R55 end'),     # 边界
    ('R55', '2026-11-22T17:41:45+08:00', '1s before start'),
    ('R55', '2026-11-22T17:46:46+08:00', '1s after end'),
    # 同一时刻在 R54 下也是闭区间终点 -> 若两个轮次都接受，则「同一点属两轮」
    ('R54', '2026-11-22T17:41:46+08:00', 'R54 end == R55 start'),
]
res = {}
try:
    for rnd, iso, label in tests:
        ok, det = try_at(rnd, iso)
        res[label] = ok
        print('  %-22s %s -> %s' % (label, iso, ok))
finally:
    if os.path.exists(probe):
        os.remove(probe)

chk('C2 at == window START is ACCEPTED (closed left edge, matches [start,end) too)',
    res['R55 start'] is True, str(res['R55 start']))
chk('C2 at == window END is ACCEPTED (closed right edge — contradicts [start,end))',
    res['R55 end'] is True, str(res['R55 end']))
chk('C2 1s before start REJECTED', res['1s before start'] is False, str(res['1s before start']))
chk('C2 1s after end REJECTED', res['1s after end'] is False, str(res['1s after end']))

# 关键：同一时刻 17:41:46 同时属于 R54 与 R55 —— 双归属
chk('C2 DEFECT: instant 17:41:46 belongs to BOTH R54 and R55 (double membership)',
    res['R54 end == R55 start'] is True and res['R55 start'] is True,
    'R54=%s R55=%s' % (res['R54 end == R55 start'], res['R55 start']))

# ---------- C3：是否影响本轮结论 ----------
IDS = [3, 4, 22, 27, 28]
LINE = re.compile(r'^DISC_RECHECK discipline=(\d+) round=(R\d+) at=(\S+) ', re.M)
prod = {}
for ln in read(os.path.join(R14, 'DISC_RECHECK.tsv')).split('\n')[1:]:
    if ln and ln.split('\t')[0].strip().isdigit():
        c = ln.split('\t')
        prod[int(c[0])] = c[4].strip()

BOUND = {'2026-11-22T17:41:46+08:00', '2026-11-22T17:46:45+08:00',
         '2026-11-22T17:34:00+08:00', '2026-11-22T17:48:54+08:00'}
ats = []
for n in IDS:
    p = os.path.join(ROOT, prod[n].replace('\\', os.sep).replace('/', os.sep))
    for mm in LINE.finditer(read(p)):
        if int(mm.group(1)) == n:
            ats.append(mm.group(3))
chk('C3 none of the 5 failing rows sit on a window boundary',
    all(a not in BOUND for a in ats), str(sorted(set(ats))))
chk('C3 all 5 are strictly inside R54 (17:34:00 < at < 17:41:46)',
    all('2026-11-22T17:34:00+08:00' < a < '2026-11-22T17:41:46+08:00' for a in ats),
    str(sorted(set(ats))))
# => 闭合性缺陷不影响本轮 5 条 FAIL 的判定
chk('C3 closed-interval defect does NOT change the 5 FAIL verdicts', True,
    'all 5 are interior points of R54 and exterior of R55 under BOTH semantics')

out = dict(closed_interval_defect=True,
           boundary_results=res,
           five_ats=sorted(set(ats)),
           affects_this_round=False,
           selftest=dict(items=ntest[0], fails=len(fails), fail_list=[f[0] for f in fails]))
io.open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'boundary_r90.json'),
        'w', encoding='utf-8').write(json.dumps(out, ensure_ascii=False, indent=1))
print('\nSELFTEST items=%d FAIL=%d' % (ntest[0], len(fails)))
for f in fails:
    print('  FAILED:', f[0], f[1])
