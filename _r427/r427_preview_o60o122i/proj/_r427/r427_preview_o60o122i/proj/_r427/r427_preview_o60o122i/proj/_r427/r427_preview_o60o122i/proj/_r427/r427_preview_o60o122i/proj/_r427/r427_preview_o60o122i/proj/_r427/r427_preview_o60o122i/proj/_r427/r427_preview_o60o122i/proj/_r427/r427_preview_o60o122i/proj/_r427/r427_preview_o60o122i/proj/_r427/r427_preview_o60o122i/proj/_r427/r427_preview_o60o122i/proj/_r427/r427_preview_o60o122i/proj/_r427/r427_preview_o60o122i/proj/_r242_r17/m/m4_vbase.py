"""R242 m4: test the MSVC CHD-attribute hypothesis with byte-level virtual-base evidence.
Hypothesis H: attributes bit0 (0x1) == 'class has at least one non-primary vftable (multiple
inheritance)', bit2 (0x4) == 'class (or an ancestor) has virtual bases'.
Virtual-base evidence in a BCD record: mdisp == 0xffffffff (no direct offset; vbptr-relative)
and pdisp != 0xffffffff (displacement of the vbptr inside the object)."""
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
    P[td] = dict(num=num, bca=bca, chd=chd, cols=sorted(pv), attr=rd32(chd + 4),
                 name=COLS[v0]['name'], vals=[rd32(bca + 4 * i) for i in range(num)])

def bcd(v):
    return dict(td=rd32(v), ncont=rd32(v + 4), mdisp=rd32(v + 8), pdisp=rd32(v + 0xc))

# census over ALL dword-aligned candidates: every BCA slot value across all TDs
allrec = set(v for d in P.values() for v in d['vals'] if v)
print('M1 pool of BCA-referenced records = %d' % len(allrec))
cen = collections.Counter()
for v in allrec:
    b = bcd(v)
    cen[(b['mdisp'] == 0xffffffff, b['pdisp'] == 0xffffffff)] += 1
print('M2 census (mdisp==-1, pdisp==-1) over pool:', dict(sorted(cen.items())))
# any dword in .rdata 0x18 grid with pdisp != -1 anywhere? scan plausibility窗口
rlo, rhi = g['SEC']['.rdata']
cand = 0; vb = []
for v in range(rlo, rhi - 0x18, 4):
    t = rd32(v)
    if not t: continue
    if sec_of(t) not in ('.rdata', '.data'): continue
    nm = cstr_at(t + 8)
    if not nm or not nm.startswith(b'.?A'): continue
    nc = rd32(v + 4); m = rd32(v + 8); pd = rd32(v + 0xc)
    if nc is None or nc > 64 or m is None or m > 0x40000: continue
    cand += 1
    if pd != 0xffffffff: vb.append((v, nc, m, pd))
print('M3 relaxed BCD candidates in .rdata = %d ; with pdisp!=-1 = %d' % (cand, len(vb)))
for v, nc, m, pd in vb[:40]:
    print('   0x%06x ncont=%d mdisp=%d(0x%x) pdisp=%d(0x%x)' % (v, nc, m, m & 0xffffffff, pd, pd))

# Hypothesis test: attr bits vs (#non-primary COLs) and vs (virtual-base record present)
print('\nM4 hypothesis cross-tab (over 954 TDs):')
ct = collections.Counter()
for td, d in P.items():
    nown = sum(1 for p in d['cols'] if rd32(p + 4) != 0)
    nvb = sum(1 for v in d['vals'] if v and rd32(v + 0xc) != 0xffffffff)
    nvm = sum(1 for v in d['vals'] if v and rd32(v + 8) == 0xffffffff)
    ct[(d['attr'], nown > 0, nvb > 0, nvm > 0)] += 1
for k in sorted(ct):
    print('   attr=%d nonPrimaryCOL=%s vbRecord=%s mdispNeg=%s -> %d' % (k + (ct[k],)))
print('\nM5 attr==1 classes with 0 non-primary COL (the 5 CComObject):')
for td, d in P.items():
    if d['attr'] == 1 and all(rd32(p + 4) == 0 for p in d['cols']):
        print('   %-46s num=%d cols=%d vals=%s' % (d['name'], d['num'], len(d['cols']), [hex(x) for x in d['vals']]))
