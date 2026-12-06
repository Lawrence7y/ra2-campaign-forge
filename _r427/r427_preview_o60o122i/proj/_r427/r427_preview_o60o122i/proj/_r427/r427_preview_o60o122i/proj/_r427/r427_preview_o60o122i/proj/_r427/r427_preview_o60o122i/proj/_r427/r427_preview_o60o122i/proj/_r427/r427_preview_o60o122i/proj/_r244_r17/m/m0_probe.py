import sys, time, collections
t0=time.time()
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
src = open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g = {'__name__': 'x'}; exec(src, g)
COLS = g['COLS']; rd32 = g['rd32']; cstr_at = g['cstr_at']
VTS = g['VTS']; bcds = g['bcds']; CL = g['CL']; NOFIT = g['NOFIT']; pick = g['pick']
print('prelude %.1fs  COLS=%d  vtables=%d  CL_classes=%d  nofit=%d' % (
    time.time()-t0, len(COLS), sum(len(v) for v in VTS.values()), len(CL), len(NOFIT)))
# record pool census
def nm(t): return (cstr_at(t+8) or b'?').decode('latin1')
COLofTD = collections.defaultdict(list)
for p,c in COLS.items(): COLofTD[c['td']].append(p)
print('distinct pTD %d' % len(COLofTD))
names = {c['td']: c['name'] for c in COLS.values()}
slots = 0; selfs = 0; foreign = 0; fclass = 0; fiface = 0
for td, pv in COLofTD.items():
    v0 = [p for p in pv if rd32(p+4)==0][0]
    chd = rd32(v0+0x10); num = rd32(chd+8); bca = rd32(chd+0xc)
    for i in range(num):
        b = rd32(bca+4*i); pt = rd32(b) if b else None
        slots += 1
        if pt == td: selfs += 1
        else:
            foreign += 1
            if pt in COLofTD: fclass += 1
            else: fiface += 1
print('slots=%d self=%d foreign=%d (class-pTD=%d iface-pTD=%d)' % (slots, selfs, foreign, fclass, fiface))
print('%.1fs total' % (time.time()-t0))
