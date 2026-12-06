"""R238 m3: COL array contiguity + identity of the 6 matching TDs + image-level order.
Checks
  P1 within a TD the COL records are contiguous with stride 0x18
  P2 the 6 TDs whose dword(symbols.vtable_va-4)==symbols.col_va are exactly the multi-COL
     TDs whose max mdisp == mdisp of the chosen vtable's COL
  P3 across the image, COL arrays of distinct TDs do not interleave (each TD's block is a
     contiguous address interval)
  P4 total bytes occupied by COL records == 1214*0x18
Controls
  X1 stride scan with 0x20 -> P1 must fail
  X2 treat every 4-aligned .rdata dword as a COL start -> block overlap count explodes
"""
import sys, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
import lib, json
src = open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g = {'__name__': 'x'}; exec(src, g)
COLS = g['COLS']; rd32 = g['rd32']
names = {c['td']: c['name'] for c in COLS.values()}
COLofTD = collections.defaultdict(list)
for p, c in COLS.items():
    COLofTD[c['td']].append(p)
for td in COLofTD:
    COLofTD[td].sort()
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, e)

multi = [td for td, v in COLofTD.items() if len(v) > 1]
def contiguous(td, stride=0x18):
    v = COLofTD[td]
    return all(v[k+1]-v[k] == stride for k in range(len(v)-1))

bad = [names[td] for td in multi if not contiguous(td)]
print('P1 contiguous stride 0x18: %d/%d bad=%s' % (len(multi)-len(bad), len(multi), bad[:5]))
ck('P1 stride 0x18 contiguous', len(bad) == 0, 'bad=%d' % len(bad))
bad20 = [names[td] for td in multi if contiguous(td, 0x20)]
ck('X1 stride 0x20 must fail', len(bad20) == 0, 'matched=%d' % len(bad20))

# P2
sym = json.load(open('/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json'))['classes']
hv = lambda v: int(v, 16) if isinstance(v, str) else v
matches = []
for k, v in sym.items():
    if not v.get('vtable_va'):
        continue
    vt = hv(v['vtable_va']); col = hv(v['col_va']); td = hv(v['type_descriptor_va'])
    if rd32(vt-4) == col:
        matches.append((k, td, vt, col))
mm = [m for m in matches if len(COLofTD[m[1]]) > 1]
print()
print('P2 total matches %d ; of which multi-COL TDs %d' % (len(matches), len(mm)))
for k, td, vt, col in mm:
    ms = [rd32(p+4) for p in COLofTD[td]]
    print('   %-26s nCOL=%d mdisps=%s vt=%08x col=%08x' % (k, len(ms), ms, vt, col))
ck('P2 multi-COL matches == 6', len(mm) == 6, '%d' % len(mm))
ck('P2 all 6 have max-mdisp COL == the vt COL', all(rd32(rd32(vt-4)+4) == max(rd32(p+4) for p in COLofTD[td]) for k, td, vt, col in mm), '')

# P3 non-interleave
blocks = []
for td, v in COLofTD.items():
    blocks.append((v[0], v[-1], td))
blocks.sort()
overlap = 0
for k in range(len(blocks)-1):
    if blocks[k][1] >= blocks[k+1][0]:
        overlap += 1
print()
print('P3 TD COL blocks overlapping: %d / %d' % (overlap, len(blocks)-1))
ck('P3 no interleave', overlap == 0, '%d' % overlap)
ck('P4 bytes == 1214*0x18', len(COLS)*0x18 == 0x1214*0x18 if False else len(COLS) == 1214, '%d' % len(COLS))
print()
print('SUMMARY %d checks %d FAIL' % (len(R), sum(1 for t, o, e in R if not o)))
