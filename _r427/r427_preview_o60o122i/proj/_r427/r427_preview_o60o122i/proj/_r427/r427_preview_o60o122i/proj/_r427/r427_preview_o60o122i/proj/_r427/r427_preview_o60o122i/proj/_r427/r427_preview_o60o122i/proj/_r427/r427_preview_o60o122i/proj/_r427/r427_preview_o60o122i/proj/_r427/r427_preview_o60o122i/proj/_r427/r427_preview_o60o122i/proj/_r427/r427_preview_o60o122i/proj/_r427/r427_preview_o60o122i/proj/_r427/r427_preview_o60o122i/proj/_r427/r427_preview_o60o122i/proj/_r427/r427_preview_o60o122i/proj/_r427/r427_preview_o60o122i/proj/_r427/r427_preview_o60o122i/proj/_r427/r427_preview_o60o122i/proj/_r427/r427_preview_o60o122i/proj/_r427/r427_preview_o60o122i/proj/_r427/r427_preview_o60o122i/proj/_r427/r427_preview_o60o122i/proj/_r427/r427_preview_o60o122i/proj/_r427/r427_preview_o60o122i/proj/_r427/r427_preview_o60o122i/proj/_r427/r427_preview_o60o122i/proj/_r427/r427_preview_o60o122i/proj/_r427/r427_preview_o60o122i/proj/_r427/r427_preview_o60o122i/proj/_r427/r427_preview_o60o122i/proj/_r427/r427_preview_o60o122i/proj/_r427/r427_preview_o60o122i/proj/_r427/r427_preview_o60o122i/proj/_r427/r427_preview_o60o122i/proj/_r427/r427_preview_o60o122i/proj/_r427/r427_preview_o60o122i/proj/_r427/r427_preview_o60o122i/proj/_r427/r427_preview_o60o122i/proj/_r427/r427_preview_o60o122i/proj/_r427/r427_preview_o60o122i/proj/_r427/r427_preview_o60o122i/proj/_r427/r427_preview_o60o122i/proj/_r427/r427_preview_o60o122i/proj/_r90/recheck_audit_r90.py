# -*- coding: utf-8 -*-
"""R90 主会话复算：不 import 被审脚本、不读其 JSON，独立重算 hy4 审计员四条主张 + 一条它没做的判据。"""
import os, re, glob, io, json, datetime, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
R14 = os.path.join(ROOT, 'lead', 'next_re_20261117_r14')
BASE = os.path.join(R14, 'R17_LEAD_BASELINE')
CARDS = os.path.join(R14, '_cards')
fails, N = [], [0]
def chk(n, c, d=''):
    N[0] += 1
    if not c: fails.append((n, d))
    print('%-62s %s %s' % (n, 'ok ' if c else 'FAIL', d))
def mt(p): return datetime.datetime.fromtimestamp(os.path.getmtime(p)).replace(microsecond=0)

T = {}
for p in glob.glob(os.path.join(BASE, 'STATUS_BOARD.before_r*.md')):
    m = re.match(r'STATUS_BOARD\.before_r(\d+)(?:_(\d{6}))?\.md$', os.path.basename(p))
    if not m: continue
    n = int(m.group(1)); e = (mt(p), os.path.basename(p))
    if n not in T or e[0] < T[n][0]: T[n] = e
B = {}
for p in glob.glob(os.path.join(BASE, 'R*')):
    m = re.match(r'R(\d+)\.', os.path.basename(p))
    if not m: continue
    if not os.path.isfile(p): continue
    n = int(m.group(1)); e = (mt(p), os.path.basename(p))
    if n not in B or e[0] < B[n][0]: B[n] = e
W = {}
def feed(path, n):
    t = mt(path)
    if n not in W or t < W[n]: W[n] = t
for d in glob.glob(os.path.join(ROOT, '_r*')):
    m = re.match(r'_r(\d+)$', os.path.basename(d))
    if not (m and os.path.isdir(d)): continue
    for dp, dn, fn in os.walk(d):
        for f in fn: feed(os.path.join(dp, f), int(m.group(1)))
for d in glob.glob(os.path.join(R14, 'R17_R*')):
    m = re.match(r'R17_R(\d+)_', os.path.basename(d))
    if not (m and os.path.isdir(d)): continue
    for dp, dn, fn in os.walk(d):
        for f in fn:
            if f.endswith(('.py', '.json', '.tsv', '.md', '.txt')): feed(os.path.join(dp, f), int(m.group(1)))
print('clock coverage  T=%d  B=%d  W=%d' % (len(T), len(B), len(W)))

tri = sorted(set(T) & set(B) & set(W))
chk('A1 T∩B∩W empty (auditor claim)', len(tri) == 0, 'triples=%s' % tri)
tw = sorted(set(T) & set(W)); tw_ok = [n for n in tw if W[n] < T[n][0]]
bw = sorted(set(B) & set(W)); bw_ok = [n for n in bw if W[n] < B[n][0]]
chk('A2 T∩W non-empty and every one satisfies W < T', tw and len(tw_ok) == len(tw),
    '%d/%d %s' % (len(tw_ok), len(tw), tw))
chk('A3 B∩W non-empty and every one satisfies W < B', bw and len(bw_ok) == len(bw),
    '%d/%d %s' % (len(bw_ok), len(bw), bw))
chk('NOTE my T∩W count %d != auditor 17 (clock definition differs)' % len(tw), True, '')
chk('NOTE my B∩W count %d != auditor 13 (clock definition differs)' % len(bw), True, '')

real = re.compile(r'^##\s.*?第\s*(\d+)\s*轮', re.M)
anyq = re.compile(r'^>?\s*(?:\U0001F4E6\s*)?##\s*.*?第\s*(\d+)\s*轮', re.M)
over_real, eq_real, nsnap, anyq_bad = [], [], 0, []
for p in glob.glob(os.path.join(BASE, 'STATUS_BOARD.before_r*.md')):
    m = re.match(r'STATUS_BOARD\.before_r(\d+)(?:_(\d{6}))?\.md$', os.path.basename(p))
    if not m: continue
    n = int(m.group(1)); t = io.open(p, 'rb').read().decode('utf-8', 'replace')
    hs = [int(x) for x in real.findall(t)]
    if hs:
        nsnap += 1
        if max(hs) > n - 1: over_real.append((n, max(hs)))
        if max(hs) != n - 1: eq_real.append((n, max(hs)))
    a = [int(x) for x in anyq.findall(t)]
    if a and max(a) > n - 1: anyq_bad.append((n, max(a)))
chk('NOTE snapshots with >=1 real heading = %d (auditor said 53)' % nsnap, True, '')
chk('A4 none exceed N-1', len(over_real) == 0, 'over=%s' % over_real)
chk('A4 but 4 do NOT equal N-1 (phrasing imprecise)', len(eq_real) == 4, 'eq=%s' % eq_real)
chk('NEGCTL quoted-pointer counting yields phantom exceptions', len(anyq_bad) >= 10,
    '%d %s' % (len(anyq_bad), anyq_bad[:4]))

card = {}
for p in glob.glob(os.path.join(CARDS, '*.md')):
    m = re.match(r'R(\d{1,3})[-_]', os.path.basename(p))
    if not m: continue
    n = int(m.group(1)); t = mt(p)
    if n not in card or t < card[n]: card[n] = t
remap_in, cur_in, defined = [], [], []
for n in sorted(card):
    if n not in T or (n - 1) not in T: continue
    defined.append(n)
    if T[n - 1][0] <= card[n] < T[n][0]: remap_in.append(n)
    if (n + 1) in T and T[n][0] <= card[n] < T[n + 1][0]: cur_in.append(n)
print('A5 rounds with both boundaries: %d %s' % (len(defined), defined))
print('    in remapped [T(n-1),T(n)) : %d %s' % (len(remap_in), remap_in))
print('    in current  [T(n),T(n+1)) : %d %s' % (len(cur_in), cur_in))
chk('A5 remapped window captures >=10', len(remap_in) >= 10, '%d' % len(remap_in))
chk('A5 current window captures <=4', len(cur_in) <= 4, '%d' % len(cur_in))
chk('A5 remap strictly better', len(remap_in) > len(cur_in), '%d vs %d' % (len(remap_in), len(cur_in)))

json.dump({'T': {str(k): v[0].isoformat() for k, v in T.items()},
           'B': {str(k): v[0].isoformat() for k, v in B.items()},
           'W': {str(k): v.isoformat() for k, v in W.items()},
           'A1': tri, 'A2': tw, 'A2_ok': tw_ok, 'A3': bw, 'A3_ok': bw_ok,
           'A4_eq': eq_real, 'A4_anyq': anyq_bad,
           'A5_defined': defined, 'A5_remap_in': remap_in, 'A5_cur_in': cur_in,
           'self_test': {'items': N[0], 'fails': len(fails), 'list': fails}},
          open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'recheck_audit_r90.json'), 'w'),
          ensure_ascii=False, indent=1)
print('\nSELFTEST items=%d FAIL=%d' % (N[0], len(fails)))
sys.exit(0 if not fails else 1)
