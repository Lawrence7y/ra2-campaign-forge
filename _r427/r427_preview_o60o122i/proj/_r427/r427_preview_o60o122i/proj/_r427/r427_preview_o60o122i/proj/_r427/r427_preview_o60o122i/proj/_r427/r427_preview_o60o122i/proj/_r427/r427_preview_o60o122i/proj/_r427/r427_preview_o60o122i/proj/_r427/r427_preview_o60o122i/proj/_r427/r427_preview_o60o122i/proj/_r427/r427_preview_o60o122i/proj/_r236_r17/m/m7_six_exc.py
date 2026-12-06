"""R236 m7: the 6 exceptions to 'dword(vt-4) is the highest-addressed COL of its TD',
plus the structural summary of the 260 unregistered vtable slots (mdisp / runlen classes).
"""
import sys, json, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib
D = lib.dword
BASE = lib.BASE
TEXT_P = lambda v: bool(v) and lib.sec_of(v) == '.text'
d = json.load(open(BASE + '/out/reverse/symbols.json'))
CL = d['classes']
I = lambda x: int(x, 16) if isinstance(x, str) else x
SEC = {n: (b, b + max(vs, rs)) for n, sva, vs, raw, rs, b in lib.SECS}

def col_at(p):
    if D(p) != 0:
        return None
    td = D(p + 0xc)
    if not td or lib.sec_of(td) not in ('.rdata', '.data'):
        return None
    nm = lib.cstr(td + 8, 200)
    if not nm or not nm.startswith(b'.?A'):
        return None
    chd = D(p + 0x10)
    if not chd or lib.sec_of(chd) not in ('.rdata', '.data'):
        return None
    num = D(chd + 8)
    if not num or not (1 <= num <= 64) or not D(chd + 0x0c):
        return None
    return dict(p=p, mdisp=D(p + 4), td=td, chd=chd, num=num, name=nm.decode('latin1'))

COLS = {}
for n in ('.rdata', '.data'):
    lo, hi = SEC[n]
    for p in range(lo + 0x18, hi - 0x18, 4):
        c = col_at(p)
        if c:
            COLS[p] = c
BYTD = collections.defaultdict(list)
for p, c in COLS.items():
    BYTD[c['td']].append(p)
for v in BYTD.values():
    v.sort()
VT_OF = {}
for n in ('.rdata', '.data'):
    lo, hi = SEC[n]
    for v in range(lo + 4, hi - 4, 4):
        c = D(v - 4)
        if c in COLS and TEXT_P(D(v)):
            VT_OF[c] = v
def runlen(v):
    n = 0
    while TEXT_P(D(v + 4 * n)):
        n += 1
    return n
REG = {I(c['vtable_va']): k for k, c in CL.items() if I(c.get('vtable_va'))}
allvt = sorted(VT_OF.values())
UNREG = [v for v in allvt if v not in REG]

print('== the 6 exceptions: registered vt is NOT the highest-address vtable of its TD ==')
n6 = 0
for k, c in sorted(CL.items(), key=lambda kv: kv[1].get('vtable_va') or ''):
    v = I(c.get('vtable_va'))
    if not v:
        continue
    cv = D(v - 4)
    if cv not in COLS:
        continue
    td = COLS[cv]['td']
    slots = sorted(VT_OF[p] for p in BYTD[td] if p in VT_OF)
    if v == slots[-1]:
        continue
    n6 += 1
    print('  class=%-32s registered vt=%08x (mdisp %d)  slots=%s'
          % (k, v, COLS[cv]['mdisp'], ['%x(m%d)' % (s, COLS[D(s - 4)]['mdisp']) for s in slots]))
print('  total exceptions = %d' % n6)

print()
print('== structural class of the 260 unregistered slots ==')
rows = []
for v in UNREG:
    c = COLS[D(v - 4)]
    rows.append((c['mdisp'], runlen(v), c['name'], c['num']))
by = collections.Counter((r[0], r[1]) for r in rows)
print('(mdisp, runlen) -> count:')
for k in sorted(by):
    print('   mdisp=%-6d runlen=%-3d n=%d' % (k[0], k[1], by[k]))
print()
print('mdisp summary: ', dict(sorted(collections.Counter(r[0] for r in rows).items())))
print('numBaseClasses of their CHD:', dict(sorted(collections.Counter(r[3] for r in rows).items())))
print()
print('== mdisp values seen across ALL 1214 COL records ==')
print(dict(sorted(collections.Counter(c['mdisp'] for c in COLS.values()).items())))

# how many registered vtables have mdisp != 0 ?
regm = collections.Counter(COLS[D(v - 4)]['mdisp'] for v in allvt if v in REG)
print('registered vtables mdisp:', dict(sorted(regm.items())))
unm = collections.Counter(COLS[D(v - 4)]['mdisp'] for v in UNREG)
print('unregistered vtables mdisp:', dict(sorted(unm.items())))
