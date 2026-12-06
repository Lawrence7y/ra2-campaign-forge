"""R242 m9: the BCD record is a VC6 RTTIBaseClassDescriptor:
   +0 pTypeDescriptor | +4 numContainedBases | +8 mdisp | +0xc pdisp | +0x10 vdisp | +0x14 attributes
Earlier rounds only ever read +0..+0xc. Census the two never-read fields and cross-tab with
the owning class's CHD attributes."""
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
allb = set(v for d in P.values() for v in d['vals'] if v)
print('pool = %d' % len(allb))
print('\n=== S1 census of the two never-read BCD fields ===')
vdisp = collections.Counter(); battr = collections.Counter(); both = collections.Counter()
for v in allb:
    vd = rd32(v + 0x10); ba = rd32(v + 0x14)
    vdisp[vd] += 1; battr[ba] += 1; both[(vd, ba)] += 1
print('S1a vdisp (+0x10) census      =', dict(sorted(vdisp.items())))
print('S1b BCD attributes (+0x14)    =', dict(sorted(battr.items())))
print('S1c (vdisp, battr) distinct   =', len(both))
for k in sorted(both)[:20]: print('     vdisp=%-12s battr=%-4s -> %d' % (k[0], k[1], both[k]))

print('\n=== S2 BCD attributes vs owning class CHD attributes ===')
# for each record: which classes reference it, and their CHD attrs
ref = collections.defaultdict(set)
for td, d in P.items():
    for v in d['vals']:
        if v: ref[v].add(P[td]['attr'])
ct = collections.Counter()
for v, attrs in ref.items():
    ct[(rd32(v + 0x14), tuple(sorted(attrs)))] += 1
print('S2a (BCDattr, set-of-referrer-CHD-attrs) -> #records:')
for k in sorted(ct): print('   battr=%-4s chdattr=%s -> %d' % (k[0], k[1], ct[k]))

print('\n=== S3 per-class: does the class own a record with battr bit set? ===')
ct3 = collections.Counter()
for td, d in P.items():
    bs = set(rd32(v + 0x14) for v in d['vals'] if v)
    vd = set(rd32(v + 0x10) for v in d['vals'] if v)
    ct3[(d['attr'], tuple(sorted(bs)), tuple(sorted(x for x in vd if x)))] += 1
for k in sorted(ct3): print('   chdattr=%d battrset=%s vdisp_nz=%s -> %d' % (k + (ct3[k],)))

print('\n=== S4 the 3 CHD attribute values with their full record field profile ===')
for a in (0, 1, 5):
    ts = [t for t in P if P[t]['attr'] == a]
    md = collections.Counter(); nc = collections.Counter(); vd = collections.Counter(); ba = collections.Counter()
    for t in ts:
        for v in P[t]['vals']:
            if not v: continue
            md[rd32(v + 8)] += 1; nc[rd32(v + 4)] += 1; vd[rd32(v + 0x10)] += 1; ba[rd32(v + 0x14)] += 1
    print('attr=%d n=%d  mdisp=%s' % (a, len(ts), dict(sorted(md.items()))))
    print('        ncont=%s' % dict(sorted(nc.items())))
    print('        vdisp=%s  battr=%s' % (dict(sorted(vd.items())), dict(sorted(ba.items()))))
