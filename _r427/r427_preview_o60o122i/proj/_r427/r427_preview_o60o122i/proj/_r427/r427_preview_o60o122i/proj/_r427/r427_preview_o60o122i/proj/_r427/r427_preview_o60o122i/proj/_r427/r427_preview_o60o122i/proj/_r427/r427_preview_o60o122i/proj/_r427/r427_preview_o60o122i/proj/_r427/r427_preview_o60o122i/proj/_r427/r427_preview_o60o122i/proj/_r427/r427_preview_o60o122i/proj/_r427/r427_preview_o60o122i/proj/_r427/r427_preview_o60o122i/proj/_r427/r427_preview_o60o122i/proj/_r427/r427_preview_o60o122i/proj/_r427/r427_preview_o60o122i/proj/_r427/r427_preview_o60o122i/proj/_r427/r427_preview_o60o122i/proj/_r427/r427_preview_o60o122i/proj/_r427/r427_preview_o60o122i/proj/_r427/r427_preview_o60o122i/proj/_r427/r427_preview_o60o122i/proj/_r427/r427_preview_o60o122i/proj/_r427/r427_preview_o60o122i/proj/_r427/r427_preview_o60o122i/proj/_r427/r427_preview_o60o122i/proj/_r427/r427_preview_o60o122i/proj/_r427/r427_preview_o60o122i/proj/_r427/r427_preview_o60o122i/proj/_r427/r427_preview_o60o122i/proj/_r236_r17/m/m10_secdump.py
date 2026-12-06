"""R236 m10: dump secondary-vtable slot0 bytes and fix F3's base conflation.

Part A: for a sample of the 260 secondary vtables (mdisp != 0) dump the first 32 bytes of
        the target and the first 6 slot targets, so the structure is visible.
Part B: F3 restricted to NON-stack bases (register bases only), which is the only meaningful
        populations for object offsets.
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
    if D(p) != 0: return None
    td = D(p + 0xc)
    if not td or lib.sec_of(td) not in ('.rdata', '.data'): return None
    nm = lib.cstr(td + 8, 200)
    if not nm or not nm.startswith(b'.?A'): return None
    chd = D(p + 0x10)
    if not chd or lib.sec_of(chd) not in ('.rdata', '.data'): return None
    num = D(chd + 8)
    if not num or not (1 <= num <= 64) or not D(chd + 0x0c): return None
    return dict(p=p, mdisp=D(p + 4), td=td, chd=chd, num=num, name=nm.decode('latin1'))

COLS = {}
for n in ('.rdata', '.data'):
    lo, hi = SEC[n]
    for p in range(lo + 0x18, hi - 0x18, 4):
        c = col_at(p)
        if c: COLS[p] = c
VT_OF = {}
for n in ('.rdata', '.data'):
    lo, hi = SEC[n]
    for v in range(lo + 4, hi - 4, 4):
        c = D(v - 4)
        if c in COLS and TEXT_P(D(v)): VT_OF[c] = v

def ins(a):
    i = lib.insn_at(a)
    return ('%08x %-20s %s %s' % (a, lib.bytes_at(a, i[1]).hex(), i[2], i[3])) if i else '%08x <undecodable>' % a

print('=== A. secondary vtables (mdisp != 0): slot0..slot5 targets ===')
scnd = sorted((c for c in COLS.values() if c['mdisp'] != 0 and c['p'] in VT_OF), key=lambda c: (c['mdisp'], VT_OF[c['p']]))
shown = collections.Counter()
for c in scnd:
    key = c['mdisp']
    if shown[key] >= 3:
        continue
    shown[key] += 1
    vt = VT_OF[c['p']]
    n = 0
    while TEXT_P(D(vt + 4 * n)):
        n += 1
    print()
    print('mdisp=%-6d vt=%08x col=%08x %-30s runlen=%d' % (c['mdisp'], vt, c['p'], c['name'][:30], n))
    for k in range(min(n, 6)):
        print('   [%d] %s' % (k, ins(D(vt + 4 * k))))

print()
print('=== B. F3 restricted to register bases ===')
store = collections.defaultdict(list)
baseof = {}
with open(BASE + '/_r234_r17/m/stores_v3.tsv') as f:
    f.readline()
    for line in f:
        a = line.rstrip('\n').split('\t')
        if a[3] == '' or a[2] in ('ABS', 'IDX', 'esp', 'ebp'):
            continue
        store[int(a[1], 16)].append(int(a[3]))
        baseof.setdefault(int(a[1], 16), set()).add(a[2])
nok = len(store)
ok = 0
bad = []
for v, lst in sorted(store.items()):
    c = COLS.get(D(v - 4))
    if c is None:
        bad.append((v, None, sorted(set(lst))))
        continue
    if all(x == c['mdisp'] for x in lst):
        ok += 1
    else:
        bad.append((v, c['mdisp'], sorted(set(lst))))
print('vtables with >=1 register-base displaced store: %d' % nok)
print('  all of whose register-base disps == COL(vt-4).mdisp : %d' % ok)
print('  counter-examples (%d):' % len(bad))
for x in bad[:15]:
    print('    vt=%08x mdisp=%-6s disps=%s' % (x[0], x[1], x[2][:10]))

print()
print('=== C. how many register-base stores are there in total, per bucket ===')
allrows = []
with open(BASE + '/_r234_r17/m/stores_v3.tsv') as f:
    f.readline()
    for line in f:
        a = line.rstrip('\n').split('\t')
        allrows.append((a[2], a[8], a[3] == ''))
print('buckets x is_stack:')
print(collections.Counter((r[1], r[0] in ('esp', 'ebp')) for r in allrows))
