# -*- coding: utf-8 -*-
"""R90：那 5 条被门禁判 FAIL 的纪律，其声称的产物事实今天是否仍然成立（机械复核）。"""
import io, os, re, hashlib, sys, json
R14 = os.path.dirname(os.path.abspath(__file__))
R14 = os.path.join(os.path.dirname(R14), 'lead', 'next_re_20261117_r14')
fails, N = [], [0]
def chk(n, c, d=''):
    N[0] += 1
    if not c: fails.append((n, d))
    print('%-56s %s %s' % (n, 'ok ' if c else 'FAIL', d))
def read(p): return io.open(p, 'rb').read()
res = {}
# 3 / 4 共用产物：anchor_check.txt
p = os.path.join(R14, 'R17_R61_FACTINDEX_V58', 'anchor_check.txt')
t = read(p).decode('utf-8', 'replace')
res['d3d4_file_bytes'] = len(read(p))
chk('d3/d4 product exists', os.path.isfile(p), p)
chk('d3/d4 product has exactly 2 DISC_RECHECK lines', t.count('DISC_RECHECK ') == 2,
    '%d' % t.count('DISC_RECHECK '))
for disc in ('discipline=3 ', 'discipline=4 '):
    line = [l for l in t.split('\n') if l.startswith('DISC_RECHECK ' + disc)]
    chk('d%s line present & unique' % disc.split('=')[1].strip(), len(line) == 1, '%d' % len(line))
# 22
p22 = os.path.join(R14, 'R17_R84_T1_NARRATIVE', 'should_exclude.tsv')
rows = [l for l in read(p22).decode('utf-8', 'replace').split('\n') if l and not l.startswith('DISC_RECHECK ')]
body = rows[1:]
tot = 0; ncol = 0
for l in body:
    c = l.split('\t')
    if len(c) >= 2:
        try:
            tot += int(c[1]); ncol += 1
        except ValueError:
            pass
res['d22_rows'] = len(body); res['d22_sum_bytes'] = tot; res['d22_numeric_cols'] = ncol
chk('d22 rows == 1468', len(body) == 1468, '%d' % len(body))
chk('d22 sum(bytes) == 149493508', tot == 149493508, '%d' % tot)
# 27
p27 = os.path.join(R14, 'R17_R81_T2_EVID', '_verdicts.tsv')
v = [l for l in read(p27).decode('utf-8', 'replace').split('\n') if l and not l.startswith('DISC_RECHECK ')]
hdr = v[0].split('\t'); body27 = v[1:]
import collections
ci = [i for i, h in enumerate(hdr) if h.strip().lower() in ('verdict',)]
res['d27_header'] = hdr; res['d27_rows'] = len(body27); res['d27_verdict_col'] = ci
cnt = collections.Counter(l.split('\t')[ci[0]].strip() for l in body27) if ci else {}
res['d27_dist'] = dict(cnt)
chk('d27 rows == 1242', len(body27) == 1242, '%d' % len(body27))
chk('d27 distribution == 732/244/266',
    dict(cnt) == {'\u5bf9\u8c61\u6284\u672c': 732, '\u8fc7\u7a0b\u8f93\u51fa': 244, '\u65e0\u6cd5\u5224\u5b9a': 266},
    str(dict(cnt)))
chk('d27 three distinct values only', len(cnt) == 3, '%d' % len(cnt))
# 28
p28 = os.path.join(R14, 'R17_R88_T1_SEMDEF', 'tier_final.tsv')
t28 = [l for l in read(p28).decode('utf-8', 'replace').split('\n') if l and not l.startswith('DISC_RECHECK ')]
b28 = t28[1:]
sum28 = 0
for l in b28:
    c = l.split('\t')
    for cell in c[1:4]:
        if cell.strip().isdigit():
            sum28 = max(sum28, 0)
res['d28_rows'] = len(b28); res['d28_header'] = t28[0].split('\t')
chk('d28 rows == 4518', len(b28) == 4518, '%d' % len(b28))
# 用表头定位 bytes 列
h28 = t28[0].split('\t')
bi = None
for i, h in enumerate(h28):
    if h.strip().lower() in ('bytes', 'size', 'size_bytes', 'nbytes'): bi = i
res['d28_bytes_col'] = (h28[bi] if bi is not None else None)
if bi is not None:
    s = 0
    for l in b28:
        c = l.split('\t')
        if len(c) > bi and c[bi].strip().isdigit(): s += int(c[bi])
    res['d28_sum_bytes'] = s
    chk('d28 sum(bytes) == 724479859', s == 724479859, '%d' % s)
else:
    chk('d28 bytes column found', False, 'header=%s' % h28)
json.dump(res, open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'r5claims_r90.json'), 'w'),
          ensure_ascii=False, indent=1)
print('\nSELFTEST items=%d FAIL=%d' % (N[0], len(fails)))
sys.exit(0 if not fails else 1)
