"""R234 m9: byte layout of the 12 twin/SYMBOL vtable pairs.

For each pair (twin at vt+0xCC, symbol vt) dump: the COL of both, all 6 COL fields,
the vtable slot count from self-delimiting runs, and the raw hex of the 0xCC span
between the two vtables.  This pins the memory layout claim down to bytes.
"""
import sys, json, collections, pickle
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib

d = json.load(open(lib.BASE + '/out/reverse/symbols.json'))
I = lambda x: int(x, 16) if isinstance(x, str) else x
CLS = {}
for k, c in d['classes'].items():
    v = I(c.get('vtable_va'))
    if v:
        CLS[v] = (k, int(c.get('vfunc_count') or 0))
info = pickle.load(open('m/twin46.pkl', 'rb'))

def runlen(v):
    n = 0
    while True:
        p = lib.dword(v + 4 * n)
        if p and lib.sec_of(p) == '.text':
            n += 1
        else:
            return n

def col_fields(col):
    return [lib.dword(col + 4 * i) for i in range(6)]

seen = {}
for x in info:
    if x['twin'] not in seen:
        seen[x['twin']] = x

res, fails = [], []
def chk(t, c, det=''):
    res.append((t, bool(c), det))
    if not c:
        fails.append((t, det))

print('== 12 pairs: RTTI column layout ==')
hdr = 'twin     vt       td        mdisp_t mdisp_v pcd_t pcd_v  chd_t chd_v  pS_t pS_v  rl_t rl_v sign_t sign_v'
print(hdr)
same_pcd = same_chd = same_pself = 0
rl_tot = collections.Counter()
for twin, x in sorted(seen.items()):
    vt = x['vt']
    ft = col_fields(x['col_t'])
    fv = col_fields(x['col_v'])
    rt, rv = runlen(twin), runlen(vt)
    rl_tot[(rt, rv)] += 1
    sig_t = lib.dword(twin)
    sig_v = lib.dword(vt)
    print('%08x %08x %08x  %-6d %-6d  %-5s %-5s  %-5s %-5s  %-4s %-4s  %-4d %-4d %-6d %-6d'
          % (twin, vt, x['td'], ft[1], fv[1], hex(ft[2]), hex(fv[2]), hex(ft[3]), hex(fv[3]),
             hex(ft[4]), hex(fv[4]), rt, rv, sig_t, sig_v))
    same_pcd += (ft[2] == fv[2])
    same_chd += (ft[3] == fv[3])
    same_pself += (ft[4] == fv[4])

print()
print('identical field counts over 12 pairs: pcd %d/12  chd %d/12  pSelf %d/12'
      % (same_pcd, same_chd, same_pself))
chk('L1 the twin and the symbol vtable share one COL object layout family: '
    'chd (COL+0x10) differs in all 12 pairs', same_chd == 0, 'same=%d' % same_chd)
chk('L2 pcd (COL+0x08) also differs in all 12 pairs', same_pcd == 0, 'same=%d' % same_pcd)
print('(runlen twin, runlen vt) tally:', dict(rl_tot))
chk('L3 every twin run is shorter than its symbol vtable run', all(t < v for t, v in rl_tot),
    str(dict(rl_tot)))

# raw span bytes between vt and twin
print()
print('== raw 0xCC span bytes vt..vt+0xCC (first pair only, then structural check) ==')
twin, x = sorted(seen.items())[0]
vt = x['vt']
span = lib.bytes_at(vt, 0xCC)
print('vt=%08x .. %08x : %s' % (vt, vt + 0xCC, span.hex()))
# does the symbol vtable run end exactly at the twin?
end_v = vt + 4 * runlen(vt)
print('symbol vtable run ends at %08x ; twin starts at %08x ; gap=%d bytes'
      % (end_v, twin, twin - end_v))
chk('L4 the symbol vtable run ends exactly where the twin begins (contiguous)',
    all((x2['vt'] + 4 * runlen(x2['vt'])) == x2['twin'] for x2 in seen.values()),
    'violations=%d' % len([x2 for x2 in seen.values()
                           if (x2['vt'] + 4 * runlen(x2['vt'])) != x2['twin']]))
print('span hex (gap region):', lib.bytes_at(end_v, 0).hex())

# slot dump of one pair
print()
print('== slot dump pair #1 ==')
for i in range(runlen(vt) + 2):
    p = lib.dword(vt + 4 * i)
    print('  vt+%02x  %08x  %s' % (4 * i, p or 0, '' if p is None else lib.sec_of(p)))

print()
nf = 0
for t, ok, det in res:
    print(('PASS  ' if ok else 'FAIL  ') + t + ('  [' + det + ']' if det else ''))
    nf += 0 if ok else 1
print('TOTAL %d assertions, %d FAIL' % (len(res), nf))
