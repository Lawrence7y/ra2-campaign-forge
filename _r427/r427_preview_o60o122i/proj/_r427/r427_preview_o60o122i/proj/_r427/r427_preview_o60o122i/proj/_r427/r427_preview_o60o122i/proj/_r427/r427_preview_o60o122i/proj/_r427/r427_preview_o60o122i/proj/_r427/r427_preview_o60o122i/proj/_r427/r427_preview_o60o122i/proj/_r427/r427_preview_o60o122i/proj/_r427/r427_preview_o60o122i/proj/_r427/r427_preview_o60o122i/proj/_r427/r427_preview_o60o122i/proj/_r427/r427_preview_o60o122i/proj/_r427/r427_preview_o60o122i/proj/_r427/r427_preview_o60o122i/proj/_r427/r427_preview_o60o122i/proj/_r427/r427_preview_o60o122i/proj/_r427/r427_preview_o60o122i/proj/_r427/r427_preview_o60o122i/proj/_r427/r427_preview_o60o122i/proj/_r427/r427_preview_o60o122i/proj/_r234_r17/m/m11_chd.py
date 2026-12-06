"""R234 m11: for the 12 twin pairs dump the ClassHierarchyDescriptor of both COLs and
the base-class array, to state exactly what the two vtables are (primary vs MI
secondary) at byte level, without guessing.

MSVC x86 RTTI (32-bit, no pSelf):
  COL      : +0x00 signature | +0x04 offset(mdisp) | +0x08 cdOffset | +0x0c pTypeDescriptor
             +0x10 pClassHierarchy | +0x14 pSelf(optional)
  CHD      : +0x00 signature | +0x04 attributes | +0x08 numBaseClasses | +0x0c pBaseClassArray
  BCA[i]   : pointer to BaseClassDescriptor
  BCD      : +0x00 pTypeDescriptor | +0x04 numContainedBases | +0x08 PMD(mdisp,pdisp,vdisp)
             +0x14 attributes | +0x18 pClassHierarchy
"""
import sys, json, pickle, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib

d = json.load(open(lib.BASE + '/out/reverse/symbols.json'))
I = lambda x: int(x, 16) if isinstance(x, str) else x
CLS = {}
for k, c in d['classes'].items():
    v = I(c.get('vtable_va'))
    if v:
        CLS[v] = (k, int(c.get('vfunc_count') or 0))

def runlen(v):
    n = 0
    while True:
        p = lib.dword(v + 4 * n)
        if p and lib.sec_of(p) == '.text':
            n += 1
        else:
            return n

def colinfo(v):
    c = lib.dword(v - 4)
    return dict(col=c, sig=lib.dword(c), mdisp=lib.dword(c + 4), pcd=lib.dword(c + 8),
                td=lib.dword(c + 0xc), chd=lib.dword(c + 0x10))

def typename(td):
    ln = lib.dword(td)
    return lib.bytes_at(td + 4, min(ln or 0, 200))

info = pickle.load(open('m/twin46.pkl', 'rb'))
seen = {}
for x in info:
    seen.setdefault(x['twin'], x)

res, fails = [], []
def chk(t, c, det=''):
    res.append((t, bool(c), det))
    if not c:
        fails.append((t, det))

rows = []
print('== 12 pairs: COL + CHD ==')
hdrchd = collections.Counter()
for twin, x in sorted(seen.items()):
    vt = x['vt']
    A, B = colinfo(twin), colinfo(vt)
    chd_t, chd_v = A['chd'], B['chd']
    n_t = lib.dword(chd_t + 8) if chd_t else None
    n_v = lib.dword(chd_v + 8) if chd_v else None
    bca_t = lib.dword(chd_t + 0xc) if chd_t else None
    bca_v = lib.dword(chd_v + 0xc) if chd_v else None
    sig_t = lib.dword(chd_t) if chd_t else None
    sig_v = lib.dword(chd_v) if chd_v else None
    rows.append(dict(twin=twin, vt=vt, td=A['td'], mdisp_t=A['mdisp'], mdisp_v=B['mdisp'],
                     chd_t=chd_t, chd_v=chd_v, n_t=n_t, n_v=n_v, bca_t=bca_t, bca_v=bca_v,
                     rl_t=runlen(twin), rl_v=runlen(vt),
                     vfc=CLS.get(vt, ('', 0))[1], cls=CLS.get(vt, ('', 0))[0],
                     name=typename(A['td'])))
    hdrchd[(A['mdisp'], B['mdisp'], n_t, n_v, sig_t, sig_v)] += 1
    print('twin=%08x vt=%08x mdisp(t,v)=(%d,%d) numBase(t,v)=(%s,%s) sig(t,v)=(%s,%s) rl=(%d,%d) vfc=%d %s'
          % (twin, vt, A['mdisp'], B['mdisp'], n_t, n_v, sig_t, sig_v,
             runlen(twin), runlen(vt), CLS.get(vt, ('', 0))[1], typename(A['td'])[:44]))
print()
print('signature tally (mdisp_t, mdisp_v, nBase_t, nBase_v, sig_t, sig_v):')
for k, n in hdrchd.items():
    print('   %-48s %d' % (str(k), n))

chk('H1 all 12 pairs: the two CHDs are DIFFERENT objects (each vtable has its own CHD)',
    all(r['chd_t'] != r['chd_v'] for r in rows), 'same=%d'
    % len([r for r in rows if r['chd_t'] == r['chd_v']]))
chk('H2 CHD signature is 0 in every one of the 24 CHDs',
    all(lib.dword(r['chd_t']) == 0 and lib.dword(r['chd_v']) == 0 for r in rows), '')
chk('H3 the twin COL mdisp is 0 in all 12 and the symbol COL mdisp is 4 in all 12',
    all(r['mdisp_t'] == 0 and r['mdisp_v'] == 4 for r in rows), '')
chk('H4 the two vtables have different slot counts (10 or 12 vs 50) in all 12',
    all(r['rl_t'] != r['rl_v'] for r in rows), '')
chk('H5 the symbol vtable slot count equals its vfunc_count (50) in all 12',
    all(r['rl_v'] == r['vfc'] for r in rows),
    'mismatch=%d' % len([r for r in rows if r['rl_v'] != r['vfc']]))

print()
print('== base-class array of both CHDs, pair #1 ==')
r = rows[0]
for tag, chd, bca, n in (('twin(disp0)', r['chd_t'], r['bca_t'], r['n_t']),
                         ('sym (disp4)', r['chd_v'], r['bca_v'], r['n_v'])):
    print(' %s chd=%08x numBase=%s bca=%s' % (tag, chd, n, hex(bca) if bca else None))
    if bca and n:
        for i in range(min(n, 6)):
            bcd = lib.dword(bca + 4 * i)
            if not bcd:
                continue
            ptd = lib.dword(bcd)
            nm = typename(ptd) if ptd else b''
            pmd = [lib.dword(bcd + 8 + 4 * k) for k in range(3)]
            print('   [%d] bcd=%08x td=%08x numContained=%s PMD(m,p,v)=%s attr=%08x chd=%08x  %s'
                  % (i, bcd, ptd or 0, lib.dword(bcd + 4), pmd, lib.dword(bcd + 0x14) or 0,
                     lib.dword(bcd + 0x18) or 0, nm[:40]))

print()
nf = 0
for t, ok, det in res:
    print(('PASS  ' if ok else 'FAIL  ') + t + ('  [' + det + ']' if det else ''))
    nf += 0 if ok else 1
print('TOTAL %d assertions, %d FAIL' % (len(res), nf))
pickle.dump(rows, open('m/chd12.pkl', 'wb'))
