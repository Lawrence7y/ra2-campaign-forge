"""R295 m01: locate all this-relative field accesses in the 27 0xa8b238 methods,
plus direct-global references to candidate field VAs. Read-only."""
import re, sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib295 import Corpus, hx

C = Corpus()
BASE = 0xa8b238
METHODS = [0x6970A0,0x6977C0,0x697AD0,0x697B70,0x697E70,0x6980C0,0x6990A0,0x699450,
           0x69A1F0,0x69A300,0x69A310,0x69AE70,0x69AE90,0x69B170,0x69B600,0x69B700,
           0x69B720,0x69B760,0x69B7E0,0x69B8C0,0x69BAB0,0x69BB40,0x69BBE0,0x69BBF0,
           0x69BC20,0x69BC60,0x69BD60]

print('== corpus', C.N, 'insns ==')

# A. this-call sites
calls = []
for a,bs,mn,op in C.ins:
    if mn == 'mov' and op.replace(' ', '') in ('ecx,0xa8b238',):
        nxt = [C.ins[i] for i in range(C.a2i[a]+1, min(C.a2i[a]+8, C.N))]
        tgt = None
        for r in nxt:
            if r[2] == 'call' and re.match(r'^0x[0-9a-f]+$', r[3]):
                tgt = int(r[3], 16); break
        calls.append((a, tgt))
from collections import Counter
cnt = Counter(t for _, t in calls if t)
print('this-call sites:', len(calls), 'with call:', sum(1 for _,t in calls if t), 'distinct:', len(cnt))
print('methods seen not in R294 list:', sorted(set(cnt) - set(METHODS)))
print('R294 methods absent now:', sorted(set(METHODS) - set(cnt)))

# B. per-method bodies: find highest this-relative displacement + / - accesses
def body_range(entry):
    i = C.a2i[entry]
    lo = max(0, i - 0x40)
    hi = min(C.N - 1, i + 4000)
    s = entry; e = None
    # walk forward for ret/int3 but stop if we run into a known entry
    j = i
    while j < hi:
        mn = C.ins[j][2]
        if mn.startswith('ret'):
            e = C.ins[j][0]; break
        j += 1
    return s, e if e else C.ins[hi][0]

rows = []
maxdisp = -1; maxsite = None
neg = []
for m in METHODS:
    s, e = body_range(m)
    per = []
    for a, bs, mn, op in C.body(s, e):
        for mt in re.finditer(r'\[(e[a-d]x|e[sd]i|ebp)\+0x([0-9a-f]+)\]', op):
            d = int(mt.group(2), 16)
            per.append((a, mn, op, d))
        for mt in re.finditer(r'\[(e[a-d]x|e[sd]i|ebp)-0x([0-9a-f]+)\]', op):
            neg.append((a, mn, op))
        for mt in re.finditer(r'\[(e[a-d]x|e[sd]i|ebp)\]', op):
            per.append((a, mn, op, 0))
    offs = sorted({p[3] for p in per})
    top = max(offs) if offs else -1
    if top > maxdisp:
        maxdisp, maxsite = top, m
    rows.append((m, s, e, offs, top))

print('\n== per-method field displacement sets ==')
for m, s, e, offs, top in rows:
    print('%06x [%06x..%06x] n=%d max=%s offs=%s' % (m, s, e, len(offs), hx(top),
          ','.join(hx(x) for x in offs)))
print('global max this-disp:', hx(maxdisp), 'in method', hx(maxsite))
print('negative-displacement accesses in these bodies:', len(neg), neg[:5])

# C. union of positive displacements
alloff = sorted({x for r in rows for x in r[3]})
print('\nunion of displacements across 27 methods (%d):' % len(alloff),
      ','.join(hx(x) for x in alloff))

# D. direct-global 0xa8e310 / 0xa8e2ac / 0xa8da78 etc.
print('\n== direct-global references 0xa8b238..0xa8e400 window ==')
import collections
win = collections.Counter()
for a,bs,mn,op in C.ins:
    for mt in re.finditer(r'0x(a8[b-f][0-9a-f]{3})\b', op):
        v = int(mt.group(1),16)
        if BASE <= v <= 0xa8e400:
            win[v] += 1
for v in sorted(win):
    print('%06x off=%s cnt=%d' % (v, hx(v-BASE), win[v]))
