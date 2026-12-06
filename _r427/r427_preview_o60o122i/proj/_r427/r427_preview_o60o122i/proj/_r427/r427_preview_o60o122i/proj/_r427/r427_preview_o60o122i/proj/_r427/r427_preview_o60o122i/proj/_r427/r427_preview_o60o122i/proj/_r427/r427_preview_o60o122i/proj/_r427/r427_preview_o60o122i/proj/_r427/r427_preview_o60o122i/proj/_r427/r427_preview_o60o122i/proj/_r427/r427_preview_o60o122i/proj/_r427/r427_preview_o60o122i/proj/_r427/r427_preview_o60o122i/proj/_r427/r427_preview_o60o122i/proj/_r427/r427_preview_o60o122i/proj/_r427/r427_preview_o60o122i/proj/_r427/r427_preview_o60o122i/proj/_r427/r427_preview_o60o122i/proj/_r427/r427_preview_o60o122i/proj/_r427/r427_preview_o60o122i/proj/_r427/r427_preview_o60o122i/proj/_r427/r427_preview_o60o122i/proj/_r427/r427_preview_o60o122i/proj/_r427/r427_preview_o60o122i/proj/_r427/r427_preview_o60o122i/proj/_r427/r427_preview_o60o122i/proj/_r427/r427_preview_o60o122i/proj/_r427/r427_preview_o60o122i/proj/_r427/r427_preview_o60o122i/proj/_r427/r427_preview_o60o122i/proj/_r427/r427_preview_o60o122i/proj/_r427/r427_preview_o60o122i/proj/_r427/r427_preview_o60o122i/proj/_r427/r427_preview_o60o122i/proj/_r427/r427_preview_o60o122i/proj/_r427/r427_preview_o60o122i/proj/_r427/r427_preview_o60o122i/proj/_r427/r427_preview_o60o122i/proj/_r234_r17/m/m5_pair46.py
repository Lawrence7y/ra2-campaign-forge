"""R234 m5: pair each of the 46 disp==mdisp(4) sites with the ctor that writes the
SAME-TD offset-0 vtable.  Because R233 proved the offset-0 slot is written by a
base-class ctor (different function), pairing must follow E8 edges, not lexical
proximity.

Steps
  1. build the 1214-sweep vtable universe with (vt -> COL, mdisp, td)
  2. for each of the 46 sites: enclosing function F (endmap prologue owner)
  3. collect F's E8 callees (direct) with their [reg]/[reg+disp] imm32 vtable stores
  4. keep callees that write a vtable of the SAME td but different vt  => base ctor
  5. if none direct, BFS one more level (depth 2) and also accept inlined writes
     anywhere in F
Controls
  N1 the pairing must not find a same-vt (self) match
  N2 requiring same TD must reduce candidates vs. any .rdata imm32 store
  N3 the byte proof at 0x55a6c0: c700c0ae7e00 writes 0x7eaec0@[eax] and
     c74004f4ad7e00 writes 0x7eadf4@[eax+4]; both COLs must share td
"""
import sys, json, collections, bisect, pickle
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib

d = json.load(open(lib.BASE + '/out/reverse/symbols.json'))
CL = d['classes']
I = lambda x: int(x, 16) if isinstance(x, str) else x
VT = {I(c['vtable_va']): (k, int(c.get('vfunc_count') or 0)) for k, c in CL.items() if I(c['vtable_va'])}
E = pickle.load(open(lib.BASE + '/_r233_r17/m/entries.pkl', 'rb'))
RD = [s for s in lib.SECS if s[0] == '.rdata'][0]
RD0, RD1 = RD[5], RD[5] + RD[4]

def is_col(p):
    if not p or lib.sec_of(p) != '.rdata':
        return False
    td = lib.dword(p + 0xc)
    if not td or lib.sec_of(td) not in ('.rdata', '.data'):
        return False
    return lib.bytes_at(td + 8, 3) == b'.?A'

SWEEP = set(v for v in range(RD0 + 4, RD1 - 4, 4)
            if is_col(lib.dword(v - 4)) and lib.dword(v) and lib.sec_of(lib.dword(v)) == '.text')

def info(v):
    c = lib.dword(v - 4)
    if not c:
        return None
    return dict(col=c, mdisp=lib.dword(c + 4), td=lib.dword(c + 0xc), sym=v in VT,
                cls=VT.get(v, ('', 0))[0], vfc=VT.get(v, ('', 0))[1])

def owner(s):
    i = bisect.bisect_right(E, s)
    return E[i - 1] if i else None

def func_e8(f, limit=4000):
    ins = lib.cfg(f, limit)
    out = []
    for a, sz, mn, op in ins:
        if mn == 'call':
            t = op.strip()
            if t.startswith('0x'):
                try:
                    out.append((a, int(t, 16)))
                except ValueError:
                    pass
    return ins, out

def imm_stores(ins):
    out = []
    for a, sz, mn, op in ins:
        if mn != 'mov':
            continue
        lhs, _, rhs = op.partition(',')
        lhs, rhs = lhs.strip(), rhs.strip()
        if not lhs.startswith('dword ptr [') or not rhs.startswith('0x'):
            continue
        try:
            v = int(rhs, 16)
        except ValueError:
            continue
        if v in SWEEP:
            out.append((a, v, lhs))
    return out

# 1. TD grouping over the sweep
by_td = collections.defaultdict(list)
for v in SWEEP:
    by_td[info(v)['td']].append(v)
print('sweep %d vtables in %d TD groups' % (len(SWEEP), len(by_td)))

A46 = []
with open('m/aeq46.txt') as f:
    next(f)
    for ln in f:
        p = ln.split()
        A46.append((int(p[0], 16), int(p[1], 16), p[2], int(p[3]), int(p[4], 16), int(p[5]),
                    int(p[6], 16), int(p[7])))
print('46-site table rows:', len(A46))

res, fails = [], []
def chk(t, c, det=''):
    res.append((t, bool(c), det))
    if not c:
        fails.append((t, det))

rows_out = []
for site, vt, base, disp, own, mdisp, td, vfc in A46:
    F = owner(site)
    ins, calls = func_e8(F)
    cands = []
    # level 0: inline in F
    for a, v, lhs in imm_stores(ins):
        ci = info(v)
        if ci and ci['td'] == td and v != vt:
            cands.append((0, F, a, v, lhs, ci))
    # level 1 / 2: callees
    lvl1 = sorted(set(t for _, t in calls))
    for c in lvl1:
        ci2, c2 = func_e8(c)
        for a, v, lhs in imm_stores(ci2):
            cj = info(v)
            if cj and cj['td'] == td and v != vt:
                cands.append((1, c, a, v, lhs, cj))
    lvl2 = set()
    for c in lvl1:
        _, cc = func_e8(c)
        lvl2 |= set(t for _, t in cc)
    lvl2 -= set(lvl1)
    for c in sorted(lvl2):
        ci3, c3 = func_e8(c)
        for a, v, lhs in imm_stores(ci3):
            cj = info(v)
            if cj and cj['td'] == td and v != vt:
                cands.append((2, c, a, v, lhs, cj))
    best = min(cands, key=lambda x: (x[0], x[2])) if cands else None
    rows_out.append(dict(site=site, vt=vt, base=base, host=F, own=own, td=td, best=best,
                         ncand=len(cands), ncall=len(calls), cands=cands[:6]))
    print('%08x vt=%08x host=%08x td=%08x calls=%-3d cand=%d  %s' %
          (site, vt, F or 0, td, len(calls), len(cands),
           '' if best is None else 'depth%d %08x %s@%08x vt=%08x md=%d sym=%s cls=%s' %
           (best[0], best[1], best[4], best[2], best[3], best[5]['mdisp'],
            best[5]['sym'], best[5]['cls'][:26])))

nfound = len([r for r in rows_out if r['best']])
d1 = collections.Counter(r['best'][0] for r in rows_out if r['best'])
print()
print('paired: %d / 46   by depth: %s' % (nfound, dict(d1)))
chk('Q1 all 46 sites pair with a same-TD offset-0 vtable writer', nfound == 46,
    'n=%d' % nfound)

# distinct base ctor set
ctors = collections.Counter(r['best'][1] for r in rows_out if r['best'])
print('distinct base/other ctors used:', len(ctors))
for c, n in ctors.most_common():
    print('   %08x  n=%d' % (c, n))

# Q2: for every candidate the vtable must have mdisp == 0 (the offset-0 slot)
bad = [r for r in rows_out if r['best'] and r['best'][5]['mdisp'] != 0]
chk('Q2 every paired offset-0 vtable has COL+0x04 == 0', not bad,
    'violations=%d' % len(bad))
# Q3: the paired vtable need not be in symbols.json (MI secondary)
mi = [r for r in rows_out if r['best'] and not r['best'][5]['sym']]
print('paired vtables absent from symbols.json: %d / %d' % (len(mi), nfound))
chk('Q3 the offset-0 twin is often a symbol-table-absent vtable', len(mi) > 0,
    'n=%d' % len(mi))

# N3 byte proof at 0x55a6c0
print()
print('== N3 byte proof 0x55a6c0 ==')
ins, calls = func_e8(0x55a6c0)
for a, v, lhs in imm_stores(ins):
    ci = info(v)
    print('  %08x  %-14s %-28s md=%-4s td=%08x sym=%s cls=%s' %
          (a, lib.bytes_at(a, 7).hex(), lhs, ci['mdisp'], ci['td'], ci['sym'], ci['cls'][:24]))
v0 = [v for a, v, lhs in imm_stores(ins) if info(v)['mdisp'] == 0]
v4 = [v for a, v, lhs in imm_stores(ins) if info(v)['mdisp'] == 4]
chk('N3a 0x55a6c0 writes one mdisp==0 and one mdisp==4 vtable', len(v0) == 1 and len(v4) == 1,
    'v0=%s v4=%s' % ([hex(x) for x in v0], [hex(x) for x in v4]))
chk('N3b those two vtables share the same TD', v0 and v4 and info(v0[0])['td'] == info(v4[0])['td'],
    'tds=%s' % [hex(info(x)['td']) for x in v0 + v4])
chk('N3c the mdisp==4 one is 0x7eadf4 and IS in symbols.json, the mdisp==0 one is not',
    v4 and v4[0] == 0x7eadf4 and info(0x7eadf4)['sym'] and v0 and not info(v0[0])['sym'],
    'v0sym=%s' % (info(v0[0])['sym'] if v0 else None))
ncallers = 0
for a, t in lib.e8_sites(lib.TEXT_VA0, lib.TEXT_VA1):
    if t == 0x55a6c0:
        ncallers += 1
print('  E8 callers of 0x55a6c0: %d' % ncallers)
chk('N3d 0x55a6c0 has more than one caller', ncallers > 1, 'n=%d' % ncallers)

pickle.dump(rows_out, open('m/pair46.pkl', 'wb'))
print()
nf = 0
for t, ok, det in res:
    print(('PASS  ' if ok else 'FAIL  ') + t + ('  [' + det + ']' if det else ''))
    nf += 0 if ok else 1
print('TOTAL %d assertions, %d FAIL' % (len(res), nf))
