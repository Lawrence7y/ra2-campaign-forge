"""R242 m11: pin down the exact byte condition of BCD attributes bit1 (0x2)."""
import sys, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
src = open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g = {'__name__': 'x'}; exec(src, g)
COLS = g['COLS']; rd32 = g['rd32']; cstr_at = g['cstr_at']; sec_of = g['sec_of']
COLofTD = collections.defaultdict(list)
for p, c in COLS.items(): COLofTD[c['td']].append(p)
P = {}
for td, pv in COLofTD.items():
    v0 = [p for p in pv if rd32(p + 4) == 0][0]
    chd = rd32(v0 + 0x10); num = rd32(chd + 8); bca = rd32(chd + 0xc)
    vals = [rd32(bca + 4 * i) for i in range(num)]
    P[td] = dict(num=num, bca=bca, chd=chd, cols=sorted(pv), attr=rd32(chd + 4),
                 name=COLS[v0]['name'], vals=vals,
                 ptd=[rd32(v) if v else None for v in vals],
                 md=[rd32(v + 8) if v else None for v in vals])
allb = sorted(set(v for d in P.values() for v in d['vals'] if v))
print('pool=%d' % len(allb))
print('\n=== T1 the 18 records with BCD bit1 or bit3, full field dump ===')
sel = [v for v in allb if rd32(v + 0x14)]
print('count = %d' % len(sel))
for v in sel:
    t = rd32(v)
    refs = [P[td]['name'] for td in P if v in P[td]['vals']]
    print('  rec=0x%06x battr=%-2d ncont=%-3d mdisp=%-6d pdisp=0x%x vdisp=0 tdName=%s' %
          (v, rd32(v + 0x14), rd32(v + 4), rd32(v + 8), rd32(v + 0xc), (cstr_at(t + 8) or b'?').decode('latin1')))
    print('       referrers(%d): %s' % (len(refs), sorted(refs)[:6]))

print('\n=== T2 candidate conditions for BCD bit1 (0x2) over the whole pool ===')
def cond(name, fn):
    a = sum(1 for v in allb if fn(v))
    tp = sum(1 for v in allb if (rd32(v + 0x14) & 0x2) and fn(v))
    P_ = sum(1 for v in allb if (rd32(v + 0x14) & 0x2))
    print('  %-40s set=%-3d bit1=%-3d hit=%-3d precision=%s' %
          (name, P_, a, tp, ('%.2f' % (tp / P_)) if P_ else '-'))
cond('mdisp != 0', lambda v: rd32(v + 8) != 0)
cond('ncont != 0', lambda v: rd32(v + 4) != 0)
cond('ncont <= 1', lambda v: rd32(v + 4) <= 1)
cond('mdisp != 0 and ncont==0', lambda v: rd32(v + 8) != 0 and rd32(v + 4) == 0)
cond('referenced by >=2 classes', lambda v: sum(1 for t in P if v in P[t]['vals']) >= 2)
cond('own record of a class with bit2', lambda v: any(P[t]['ptd'] and P[t]['ptd'][0] == rd32(v) for t in P if P[t]['attr'] & 4))
print('  bit1 records:', [hex(v) for v in allb if rd32(v + 0x14) & 0x2])

print('\n=== T3 is BCD attributes a pure function of the record bytes? (COMDAT) ===')
# check: same (pTD,ncont,mdisp,pdisp,vdisp) -> same attributes
key = collections.defaultdict(set)
for v in allb:
    key[(rd32(v), rd32(v + 4), rd32(v + 8), rd32(v + 0xc), rd32(v + 0x10))].add(rd32(v + 0x14))
print('T3a distinct 5-tuples = %d ; with >1 attributes = %d' % (len(key), sum(1 for s in key.values() if len(s) > 1)))
print('T3b 6-tuple (incl attributes) distinct = %d over %d records' %
      (len(set((rd32(v), rd32(v + 4), rd32(v + 8), rd32(v + 0xc), rd32(v + 0x10), rd32(v + 0x14)) for v in allb)), len(allb)))

print('\n=== T4 bit1 record: what makes it special (the 4 value-9 records) ===')
for v in allb:
    if rd32(v + 0x14) & 0x8:
        t = rd32(v)
        print('  rec=0x%06x td=0x%06x name=%s ncont=%d mdisp=%d' %
              (v, t, (cstr_at(t + 8) or b'?').decode('latin1'), rd32(v + 4), rd32(v + 8)))
        print('       raw18: %s' % g['DATA'][[i for i in (0,)][0]:0].hex() or 'see below')
        import bisect as _b
        rr = []
        for n_, sva_, vs_, raw_, rs_, base_ in g['lib'].SECS:
            if rs_: rr.append((base_, base_ + rs_, raw_ - base_))
        rr.sort(); rs2 = [x[0] for x in rr]
        def off(va):
            i = _b.bisect_right(rs2, va) - 1
            b, e, d = rr[i]
            return va + d
        print('       bytes: %s' % g['DATA'][off(v):off(v) + 0x18].hex())
        print('       refs : %s' % sorted(P[td2]['name'] for td2 in P if v in P[td2]['vals']))
