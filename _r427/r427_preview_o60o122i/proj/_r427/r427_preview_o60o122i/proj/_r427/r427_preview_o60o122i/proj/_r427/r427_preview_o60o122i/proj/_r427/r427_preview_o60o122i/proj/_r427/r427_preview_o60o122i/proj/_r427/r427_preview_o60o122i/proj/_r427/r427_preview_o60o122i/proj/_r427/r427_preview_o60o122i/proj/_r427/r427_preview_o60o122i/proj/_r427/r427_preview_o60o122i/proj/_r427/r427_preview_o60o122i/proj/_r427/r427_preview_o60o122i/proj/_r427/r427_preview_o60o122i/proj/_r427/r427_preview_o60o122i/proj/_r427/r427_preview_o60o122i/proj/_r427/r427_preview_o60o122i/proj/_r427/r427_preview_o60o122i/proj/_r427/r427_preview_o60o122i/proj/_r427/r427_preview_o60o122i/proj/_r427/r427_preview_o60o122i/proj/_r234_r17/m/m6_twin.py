"""R234 m6: the geometry of the "twin" vtables found by m5.

m5 paired all 46 disp==4 sites with an in-caller offset-0 vtable store of the same
TD.  Here: the exact address relation, run lengths, vfunc counts, COL distance, and
the store immediates sequence inside the ctor.

Invariant under test (derived from m5 printout): twin = vt + 0xCC for all 46.
Controls
  N1  if 0xCC were an accident, the distribution would not be a single value
  N2  both vtables must be self-delimiting .rdata runs ending in a non-.text dword
  N3  the two COLs must both be .rdata and carry identical TD pointers
"""
import sys, json, collections, pickle
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib

d = json.load(open(lib.BASE + '/out/reverse/symbols.json'))
CL = d['classes']
I = lambda x: int(x, 16) if isinstance(x, str) else x
VT = {I(c['vtable_va']): (k, int(c.get('vfunc_count') or 0)) for k, c in CL.items() if I(c['vtable_va'])}
rows = pickle.load(open('m/pair46.pkl', 'rb'))

def runlen(v):
    n = 0
    while True:
        p = lib.dword(v + 4 * n)
        if p and lib.sec_of(p) == '.text':
            n += 1
        else:
            return n

res, fails = [], []
def chk(t, c, det=''):
    res.append((t, bool(c), det))
    if not c:
        fails.append((t, det))

deltas = collections.Counter()
info = []
for r in rows:
    b = r['best']
    if not b:
        continue
    twin, vt = b[3], r['vt']
    delta = twin - vt
    deltas[delta] += 1
    ci_t, ci_v = lib.dword(twin - 4), lib.dword(vt - 4)
    info.append(dict(site=r['site'], host=r['host'], vt=vt, twin=twin, delta=delta,
                     col_t=ci_t, col_v=ci_v, col_delta=ci_t - ci_v,
                     td=lib.dword(ci_v + 0xc),
                     rl_v=runlen(vt), rl_t=runlen(twin),
                     vfc_v=VT.get(vt, ('', 0))[1], vfc_t=VT.get(twin, ('', 0))[1]))
print('twin - vt deltas:', dict(deltas))
chk('T1 twin is at vt + 0xCC for all 46', list(deltas) == [0xCC] and deltas[0xCC] == 46,
    'deltas=%s' % dict(deltas))

cd = collections.Counter(x['col_delta'] for x in info)
print('COL(twin) - COL(vt):', dict(cd))
chk('T2 the two COLs are also 0xCC apart (same .rdata neighbourhood)',
    list(cd) == [0xCC], 'deltas=%s' % dict(cd))
chk('T3 every COL of the pair is .rdata and shares one TD',
    all(lib.sec_of(x['col_t']) == '.rdata' and lib.sec_of(x['col_v']) == '.rdata'
        and lib.dword(x['col_t'] + 0xc) == lib.dword(x['col_v'] + 0xc) for x in info), '')
rl = collections.Counter((x['rl_v'], x['rl_t']) for x in info)
print('(runlen twin_at_+0xcc, runlen vt) pairs:', dict(rl))
chk('T4 both runs are self-delimiting .rdata runs (0 < rl < 200)',
    all(0 < x['rl_v'] < 200 and 0 < x['rl_t'] < 200 for x in info), '')
vfc = collections.Counter((x['vfc_v'], x['vfc_t']) for x in info)
print('(vfc of twin, vfc of vt) from symbols (twin not in symbols => 0):', dict(vfc))

# per-distinct-twin detail
seen = {}
for x in info:
    if x['twin'] not in seen:
        seen[x['twin']] = x
print()
print('== 12 distinct twins ==')
for twin, x in sorted(seen.items()):
    print('twin=%08x vt=%08x td=%08x rl_twin=%-4d rl_vt=%-4d col_t=%08x col_v=%08x host=%08x' %
          (twin, x['vt'], x['td'], x['rl_t'], x['rl_v'], x['col_t'], x['col_v'], x['host']))
chk('T5 there are exactly 12 distinct twins', len(seen) == 12, 'n=%d' % len(seen))
chk('T6 every twin is absent from symbols.json', all(t not in VT for t in seen), '')

# the two write immediates inside each ctor: order and byte encoding
print()
print('== 46 ctors: immediate write order (twin@disp0 first?) ==')
bad = 0
for r in rows:
    b = r['best']
    host, twin = r['host'], b[3]
    ins = lib.cfg(host, 4000)
    seq = []
    for a, sz, mn, op in ins:
        lhs, _, rhs = op.partition(',')
        lhs, rhs = lhs.strip(), rhs.strip()
        if mn != 'mov' or not lhs.startswith('dword ptr [') or not rhs.startswith('0x'):
            continue
        try:
            v = int(rhs, 16)
        except ValueError:
            continue
        if v in (twin, r['vt']):
            seq.append((a, v, lhs))
    order_ok = len(seq) == 2 and seq[0][1] == twin and seq[1][1] == r['vt'] and \
        seq[0][0] < seq[1][0] and seq[1][0] - seq[0][0] <= 0x20
    if not order_ok:
        bad += 1
        print('  ANOMALY %08x seq=%s' % (r['site'], [(hex(a), hex(v), l) for a, v, l in seq]))
chk('T7 in every one of the 46 ctors the twin (disp 0) is written before the +4 slot, gap <= 0x20',
    bad == 0, 'anomalies=%d' % bad)

print()
nf = 0
for t, ok, det in res:
    print(('PASS  ' if ok else 'FAIL  ') + t + ('  [' + det + ']' if det else ''))
    nf += 0 if ok else 1
print('TOTAL %d assertions, %d FAIL' % (len(res), nf))
pickle.dump(info, open('m/twin46.pkl', 'wb'))
