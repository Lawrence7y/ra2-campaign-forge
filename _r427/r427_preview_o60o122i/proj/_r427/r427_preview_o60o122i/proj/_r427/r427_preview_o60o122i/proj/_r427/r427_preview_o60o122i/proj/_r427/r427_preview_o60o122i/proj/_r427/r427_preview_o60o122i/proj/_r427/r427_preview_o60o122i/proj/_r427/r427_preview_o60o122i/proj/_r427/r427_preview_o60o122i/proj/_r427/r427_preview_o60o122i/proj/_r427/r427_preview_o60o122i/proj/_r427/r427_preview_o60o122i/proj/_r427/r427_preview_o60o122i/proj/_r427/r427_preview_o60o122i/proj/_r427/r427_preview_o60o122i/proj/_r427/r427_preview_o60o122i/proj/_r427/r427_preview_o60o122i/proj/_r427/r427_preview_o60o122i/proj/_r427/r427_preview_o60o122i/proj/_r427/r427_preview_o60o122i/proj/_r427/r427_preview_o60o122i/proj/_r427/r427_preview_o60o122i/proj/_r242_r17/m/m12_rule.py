"""R242 m12: exact rule for BCD attributes bit1 (0x2) with a proper census (m11 printed labels
were swapped; re-derive cleanly) and controls."""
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
def nm(t): return (cstr_at(t + 8) or b'?').decode('latin1')

print('=== U1 pool census of BCD attributes (correct labels) ===')
c = collections.Counter(rd32(v + 0x14) for v in allb)
print('U1a BCD attributes over 1002 records =', dict(sorted(c.items())), 'sum=%d' % sum(c.values()))

print('\n=== U2 all records whose pTD is UUnknown (0x7fb080 record td) ===')
unk = [v for v in allb if nm(rd32(v)) == '.?AUIUnknown@@']
print('U2a count = %d' % len(unk))
for v in unk:
    print('   rec=0x%06x mdisp=%-6d ncont=%-2d battr=%-2d refs=%d' %
          (v, rd32(v + 8), rd32(v + 4), rd32(v + 0x14), sum(1 for t in P if v in P[t]['vals'])))

print('\n=== U3 candidate rule: bit1 <=> the referencing class has this SAME pTD at >=2 mdisp ===')
def multi(td, pt):
    return len(set(m for t, m in zip(P[td]['ptd'], P[td]['md']) if t == pt)) > 1
pairs = 0; agree = 0; viol = []
for td, d in P.items():
    for i, v in enumerate(d['vals']):
        if not v: continue
        pairs += 1
        want = bool(rd32(v + 0x14) & 0x2)
        got = multi(td, d['ptd'][i])
        if want == got: agree += 1
        elif len(viol) < 15: viol.append((d['name'], nm(d['ptd'][i]), hex(v), rd32(v + 0x14), want, got))
print('U3a pairs=%d agree=%d viol=%d' % (pairs, agree, pairs - agree))
for x in viol: print('     %-46s pTD=%-24s rec=%s battr=%d want=%s got=%s' % x)

print('\n=== U4 record-level rule: bit1 <=> record pTD is UUnknown AND that record mdisp != 0? ===')
for cond_name, fn in [
    ('pTD==UUnknown', lambda v: nm(rd32(v)) == '.?AUIUnknown@@'),
    ('pTD==UUnknown and mdisp!=0', lambda v: nm(rd32(v)) == '.?AUIUnknown@@' and rd32(v + 8) != 0),
    ('ncont==0', lambda v: rd32(v + 4) == 0),
    ('ncont==0 and pTD==UUnknown', lambda v: rd32(v + 4) == 0 and nm(rd32(v)) == '.?AUIUnknown@@'),
]:
    s = [v for v in allb if fn(v)]; b = [v for v in allb if rd32(v + 0x14) & 0x2]
    tp = len([v for v in s if rd32(v + 0x14) & 0x2])
    print('  %-34s cond=%3d bit1=%3d overlap=%3d' % (cond_name, len(s), len(b), tp))

print('\n=== U5 the 33 CHD-bit2 classes vs their UUnknown record multiset ===')
for a in (0, 1, 5):
    ts = [t for t in P if P[t]['attr'] == a]
    k = collections.Counter()
    for t in ts:
        u = [v for v in P[t]['vals'] if v and nm(rd32(v)) == '.?AUIUnknown@@']
        k[len(u)] += 1
    print('  attr=%d : #UUnknown-records-per-class histogram = %s' % (a, dict(sorted(k.items()))))

print('\n=== U6 control: is bit1 uniform per record across referrers? ===')
by = collections.defaultdict(set)
for td, d in P.items():
    for v in d['vals']:
        if v: by[v].add(rd32(v + 0x14))
print('U6a records with >1 distinct BCD attributes = %d/%d' % (sum(1 for s in by.values() if len(s) > 1), len(by)))
print('U6b (they are COMDAT-identical records, so 6-tuple distinctness holds: %s)'
      % (len(set((rd32(v), rd32(v + 4), rd32(v + 8), rd32(v + 0xc), rd32(v + 0x10), rd32(v + 0x14)) for v in allb)) == len(allb)))
