"""R244 shared prelude: BCA/CHD structures keyed by class TypeDescriptor VA."""
import sys, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
src = open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g = {'__name__': 'x'}; exec(src, g)
COLS = g['COLS']; rd32 = g['rd32']; cstr_at = g['cstr_at']; VTS = g['VTS']
CL = g['CL']; NOFIT = g['NOFIT']; pick = g['pick']; bcds = g['bcds']

def nm(t):
    if not t: return '?'
    return (cstr_at(t + 8) or b'?').decode('latin1')

COLofTD = collections.defaultdict(list)
for p, c in COLS.items(): COLofTD[c['td']].append(p)

P = {}          # class td -> dict
for td, pv in COLofTD.items():
    v0 = sorted(pv)[0]
    chd = rd32(v0 + 0x10); num = rd32(chd + 8); bca = rd32(chd + 0xc)
    recs = []
    for i in range(num):
        b = rd32(bca + 4 * i)
        recs.append(dict(i=i, rec=b, ptd=rd32(b) if b else None, ncont=rd32(b + 4) if b else 0,
                         mdisp=rd32(b + 8) if b else None, pdisp=rd32(b + 0xc) if b else None,
                         attr=rd32(b + 0x14) if b else None))
    P[td] = dict(td=td, chd=chd, num=num, bca=bca, name=nm(td), recs=recs,
                 cols=sorted(pv), attr=rd32(chd + 4), self_col=v0)

CLASS = set(P)                      # pTDs that are classes (have their own CHD/BCA)
base = {td: set(r['ptd'] for r in P[td]['recs'] if r['ptd']) for td in P}
def md_of(td, ptd):
    """mdisp of the (first) record in td's BCA whose pTD == ptd"""
    for r in P[td]['recs']:
        if r['ptd'] == ptd: return r['mdisp']
    return None
def attrs_of(td, ptd):
    return [r['attr'] for r in P[td]['recs'] if r['ptd'] == ptd]

# CL keyed by td with pTD preserved: (offset(COL mdisp), ifc td, ifc name, nslots, vtable va)
CLP = collections.defaultdict(list)
for c, vs in VTS.items():
    h = bcds(COLS[c])
    for v in vs:
        cand = pick(h, COLS[c]['mdisp'])
        if len(cand) != 1: continue
        rec = cand[0]
        rtd = rd32(rec['td']) if False else None
        CLP[COLS[c]['td']].append(dict(off=COLS[c]['mdisp'], ptd=rec['td'],
                                       name=rec['name'], ns=0, v=v))
# recompute slot counts per vtable
CLP2 = collections.defaultdict(list)
for c, vs in VTS.items():
    h = bcds(COLS[c])
    for v in vs:
        cand = pick(h, COLS[c]['mdisp'])
        if len(cand) != 1: continue
        CLP2[COLS[c]['td']].append(dict(off=COLS[c]['mdisp'], ptd=cand[0]['td'],
                                        name=cand[0]['name'], v=v))

def cents(td):
    """(slot_index, pTD, mdisp, attr, ncont) for every BCA slot of class td"""
    return [(r['i'], r['ptd'], r['mdisp'], r['attr'], r['ncont']) for r in P[td]['recs']]

def dd(v):
    return None if v is None else (v - (1 << 32) if v >= (1 << 31) else v)
