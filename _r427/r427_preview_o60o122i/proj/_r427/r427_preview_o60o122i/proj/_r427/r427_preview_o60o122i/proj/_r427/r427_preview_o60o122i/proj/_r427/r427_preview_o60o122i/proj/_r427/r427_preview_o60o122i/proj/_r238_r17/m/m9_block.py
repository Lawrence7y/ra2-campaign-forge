"""R238 m9: per-TD RTTI block anatomy (the decisive round).
Model under test:
  block(TD) = [interface COLs 0x18 each][TD-own BCD records 0x18 each][BCA num*4]
              [pad -> CHD 0x10][primary COL 0x18]      all in one contiguous run
  and a TD's BCA may point to BCD records that live in an ANCESTOR TD's block (sharing).
Checks
  A1 per TD all its COLs share one (chd, bca, num)                       expect 954/954
  A2 primary COL address == chd + 0x10                                   expect 954/954
  A3 chd == align16(bca + 4*num)  i.e. pad = (16 - ((bca+4num) % 16)) % 16 in {4,8,12,0}
  A4 every BCA entry resolves to a BCD with pTypeDescriptor naming a class whose own TD block
     exists in COLS (i.e. cross-block sharing is visible)
  A5 for each TD: #BCA entries inside own block gap vs outside -> histogram
  A6 distinct BCD record addresses across the whole image; reuse histogram (how many TDs
     reference the same BCD)
  A7 the interface COLs of a TD are all strictly below its first own BCD
Controls
  X1 assume blocks never share BCDs -> A5 outside count would be 0 (must fail)
  X2 pad rule with align8 -> mixture of two pad values collapses
"""
import sys, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
import lib
src = open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g = {'__name__': 'x'}; exec(src, g)
COLS = g['COLS']; rd32 = g['rd32']; cstr_at = g['cstr_at']; sec_of = g['sec_of']
names = {c['td']: c['name'] for c in COLS.values()}
COLofTD = collections.defaultdict(list)
for p, c in COLS.items():
    COLofTD[c['td']].append(p)
for td in COLofTD:
    COLofTD[td].sort()
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, e)

def bcd(p):
    td = rd32(p)
    if not td or sec_of(td) not in ('.rdata', '.data'):
        return None
    nm = cstr_at(td + 8)
    if not nm or not nm.startswith(b'.?A'):
        return None
    ncont = rd32(p + 4); mdisp = rd32(p + 8); pdisp = rd32(p + 0xc)
    if ncont is None or ncont > 64 or pdisp != 0xffffffff:
        return None
    if mdisp is None or mdisp > 0x40000:
        return None
    return (td, ncont, mdisp)

# A1
a1 = 0; bad1 = []
for td, v in COLofTD.items():
    s = set()
    for p in v:
        s.add((rd32(p + 0x10), rd32(rd32(p + 0x10) + 0xc), rd32(rd32(p + 0x10) + 8)))
    if len(s) == 1:
        a1 += 1
    else:
        bad1.append((names[td], len(s)))
print('A1 all COLs of a TD share one (chd,bca,num): %d/%d' % (a1, len(COLofTD)))
ck('A1 shared CHD', a1 == len(COLofTD), 'bad=%s' % bad1[:4])

# A2 + A3
a2 = 0; a3 = 0; pad = collections.Counter(); bad3 = []
prim_map = {}
for td, v in COLofTD.items():
    prim = [p for p in v if rd32(p + 4) == 0]
    if len(prim) != 1:
        continue
    prim_map[td] = prim[0]
    chd = rd32(prim[0] + 0x10)
    if prim[0] == chd + 0x10:
        a2 += 1
    num = rd32(chd + 8); bca = rd32(chd + 0xc)
    end = bca + 4 * num
    d = chd - end
    pad[d] += 1
    if end % 16 == 0 and d == 0 or end % 16 == 4 and d == 12 or end % 16 == 8 and d == 8 or end % 16 == 12 and d == 4:
        a3 += 1
    else:
        bad3.append((names[td], hex(end), d, end % 16))
print('A2 primary COL == chd+0x10: %d/%d' % (a2, len(prim_map)))
ck('A2 primary follows CHD', a2 == len(prim_map), '')
print('A3 pad=chd-(bca+4num) histogram:', dict(sorted(pad.items())))
print('   (bca+4num)%16 histogram:', dict(sorted(collections.Counter(((rd32(rd32(p)+0xc) or 0) + 4*(rd32(rd32(p)+8) or 0)) % 16 for p in prim_map.values()).items())))
ck('A3 chd == align16(bca+4num)', a3 == len(prim_map), 'bad=%s' % bad3[:4])

# A4/A5/A6/A7
bcas = {}
for td, p in prim_map.items():
    chd = rd32(p + 0x10); num = rd32(chd + 8); bca = rd32(chd + 0xc)
    bcas[td] = (bca, num, chd)
bcd_ref = collections.Counter()
inside = collections.Counter(); outside = 0; bad4 = []
for td, (bca, num, chd) in bcas.items():
    own = set(COLofTD[td])
    # own block start: lowest COL address of the TD
    lo = min(own)
    ins = 0
    for k in range(num):
        q = rd32(bca + 4 * k)
        s = bcd(q)
        if not s:
            bad4.append((names[td], k, hex(q or 0))); continue
        bcd_ref[q] += 1
        if lo - 0x400 <= q < chd:
            ins += 1
        else:
            outside += 1
    inside[ins] += 1
print()
print('A4 unresolvable BCA entries: %d %s' % (len(bad4), bad4[:4]))
ck('A4 all BCA entries resolve', len(bad4) == 0, '%d' % len(bad4))
print('A5 #own-block BCA entries histogram:', dict(sorted(inside.items())))
print('   outside entries total:', outside)
ck('X1 cross-block sharing exists', outside > 0, '%d' % outside)
print('A6 distinct BCD addresses: %d ; reuse histogram:' % len(bcd_ref), dict(sorted(collections.Counter(bcd_ref.values()).items())))
shared = sum(1 for v in bcd_ref.values() if v > 1)
print('   BCDs referenced by more than one TD: %d (%.1f%%)' % (shared, 100.0 * shared / len(bcd_ref)))
ck('A6 sharing is dominant', shared * 2 > len(bcd_ref), '%d/%d' % (shared, len(bcd_ref)))

# A7 interface COLs below first own BCD
a7 = 0
for td, (bca, num, chd) in bcas.items():
    own = COLofTD[td]
    if len(own) == 1:
        a7 += 1
        continue
    firstbcd = min(rd32(bca + 4 * k) for k in range(num) if bcd(rd32(bca + 4 * k)))
    if max(own) == prim_map[td] and all(q < firstbcd for q in own if q != prim_map[td]):
        a7 += 1
print('A7 interface COLs all below the TD first own BCD: %d/%d' % (a7, len(bcas)))
ck('A7 ordering law', a7 == len(bcas), '')

# X2 align8
x2 = collections.Counter()
for td, (bca, num, chd) in bcas.items():
    end = bca + 4 * num
    x2[(8 - (end % 8)) % 8] += 1
print('X2 align8 pad histogram:', dict(sorted(x2.items())))
ck('X2 align8 leaves two pad values', len(x2) > 1, str(len(x2)))
print()
print('SUMMARY %d checks %d FAIL' % (len(R), sum(1 for t, o, e in R if not o)))
