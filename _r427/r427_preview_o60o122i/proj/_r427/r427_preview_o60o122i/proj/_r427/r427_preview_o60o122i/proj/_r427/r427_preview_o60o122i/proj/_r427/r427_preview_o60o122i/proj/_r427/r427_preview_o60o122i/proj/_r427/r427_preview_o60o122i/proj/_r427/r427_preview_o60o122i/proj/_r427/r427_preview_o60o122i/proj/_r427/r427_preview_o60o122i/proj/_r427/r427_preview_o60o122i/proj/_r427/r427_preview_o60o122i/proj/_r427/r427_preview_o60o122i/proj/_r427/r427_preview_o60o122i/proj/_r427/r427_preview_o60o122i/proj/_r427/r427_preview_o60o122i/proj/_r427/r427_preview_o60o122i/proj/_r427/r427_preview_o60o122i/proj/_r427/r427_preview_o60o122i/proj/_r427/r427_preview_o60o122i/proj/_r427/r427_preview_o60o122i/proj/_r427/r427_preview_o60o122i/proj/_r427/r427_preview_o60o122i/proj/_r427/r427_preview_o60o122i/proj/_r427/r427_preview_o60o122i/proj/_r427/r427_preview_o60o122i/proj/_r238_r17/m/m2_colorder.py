"""R238 m2: COL array ordering inside a TD + which COL symbols.json names.
Checks
  O1 for every TD with >1 COL: address order == descending mdisp (strict)
  O2 the COL whose mdisp==0 is the HIGHEST address COL in its TD
  O3 min-address COL == max-mdisp COL
  O4 for the 88 mismatch rows the chosen vt's COL mdisp is 0 (82) / 4 (6)
  O5 count of TDs by nCOL
Controls
  X1 shuffle test: sort by address ascending and compare mdisp strictly decreasing violation
      count vs a random permutation baseline
  X2 mdisp of COL+0x04 vs COL+0x08 (wrong field) -> ordering law breaks
"""
import sys, collections, random
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
import lib
import json
src = open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g = {'__name__': 'x'}; exec(src, g)
COLS = g['COLS']; rd32 = g['rd32']; CL = g['CL']
names = {c['td']: c['name'] for c in COLS.values()}
COLofTD = collections.defaultdict(list)
for p, c in COLS.items():
    COLofTD[c['td']].append(p)
for td in COLofTD:
    COLofTD[td].sort()
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, e)
def md(p, d=4): return rd32(p + d)

print('COL total', len(COLS), 'TD', len(COLofTD))
print('nCOL histogram', dict(sorted(collections.Counter(len(v) for v in COLofTD.values()).items())))
ck('O5 nCOL histogram {1:860,2:10,3:6,4:76,5:1,7:1}',
   collections.Counter(len(v) for v in COLofTD.values()) == {1:860,2:10,3:6,4:76,5:1,7:1},
   str(dict(sorted(collections.Counter(len(v) for v in COLofTD.values()).items()))))

multi = [td for td, v in COLofTD.items() if len(v) > 1]
bad1 = []; bad2 = []; bad3 = []
for td in multi:
    v = COLofTD[td]
    ms = [md(p) for p in v]
    if any(ms[k] <= ms[k+1] for k in range(len(ms)-1)):
        bad1.append((names[td], [hex(x) for x in v], ms))
    if ms[-1] != 0:
        bad2.append((names[td], ms))
    mx = max(ms)
    if ms[0] != mx:
        bad3.append((names[td], ms, hex(v[0]), hex(v[[i for i, x in enumerate(ms) if x == mx][0]])))
print()
print('O1 address order == strictly descending mdisp: %d/%d  viol=%s' % (len(multi)-len(bad1), len(multi), bad1[:4]))
ck('O1 descending mdisp by address', len(bad1) == 0, 'viol=%d' % len(bad1))
print('O2 mdisp==0 COL is highest address: %d/%d  bad=%s' % (len(multi)-len(bad2), len(multi), bad2[:4]))
ck('O2 mdisp0 at highest address', len(bad2) == 0, 'bad=%d' % len(bad2))
print('O3 min-address COL == max-mdisp COL: %d/%d  bad=%s' % (len(multi)-len(bad3), len(multi), bad3[:4]))
ck('O3 min addr == max mdisp', len(bad3) == 0, 'bad=%d' % len(bad3))

# X2 wrong field
badx = 0
for td in multi:
    v = COLofTD[td]
    ms = [md(p, 8) for p in v]
    if any(ms[k] <= ms[k+1] for k in range(len(ms)-1)):
        badx += 1
print('X2 using COL+0x08 as mdisp: violations %d/%d' % (badx, len(multi)))
ck('X2 wrong field breaks the law', badx > len(multi)//2, '%d' % badx)

# X1 random permutation baseline
rev = 0
for td in multi:
    v = COLofTD[td]
    ms = [md(p) for p in reversed(v)]
    if any(ms[k] <= ms[k+1] for k in range(len(ms)-1)):
        rev += 1
print('X1 reversed address order violations %d/%d' % (rev, len(multi)))
ck('X1 reversed order violates all', rev == len(multi), '%d' % rev)

# O4 the 88
sym = json.load(open('/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json'))['classes']
hv = lambda v: int(v, 16) if isinstance(v, str) else v
dist = collections.Counter()
for k, v in sym.items():
    if not v.get('vtable_va'):
        continue
    vt = hv(v['vtable_va']); col = hv(v['col_va'])
    d = rd32(vt - 4)
    if d != col:
        dist[(md(col), md(d))] += 1
print()
print('O4 (mdisp(col_va), mdisp(dword(vt-4))) for the 88:', dict(sorted(dist.items())))
ck('O4 88 = {(12,0):76,(24,4):6,(4,0):1,(44,0):1,(1728,0):1,(21784,0):3}',
   dict(sorted(dist.items())) == {(12,0):76,(24,4):6,(4,0):1,(44,0):1,(1728,0):1,(21784,0):3}, str(dict(sorted(dist.items()))))
print()
print('SUMMARY %d checks %d FAIL' % (len(R), sum(1 for t, o, e in R if not o)))
