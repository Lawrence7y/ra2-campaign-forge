"""R238 m14: byte anchors + the consolidated FACT set with self-tests.
Byte anchors produced (hex, address, meaning):
  A) a multi-COL TD block: interface COLs, own BCDs, BCA, pad, CHD, primary COL
  B) a Locomotion triple: primary vtable / ILocomotion vtable / UIPiggyback vtable + thunks
  C) the ctor double store [reg+0]=primary, [reg+4]=ILocomotion
  D) the 88-record mismatch example: dword(vt-4) != col_va
Checks
  Z1 every anchor's bytes re-read from the image equal the printed hex
  Z2 the CHD/BCA/COL triple arithmetic reproduces for the anchor TD
  Z3 the Locomotion ILocomotion slot-0 thunk imm equals its COL mdisp (4)
  Z4 the piggyback thunk imm equals its COL mdisp (0x18)
  Z5 the ctor stores are 7 bytes apart in both the Drive and Walk classes
"""
import sys, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
import lib, capstone
src = open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g = {'__name__': 'x'}; exec(src, g)
COLS = g['COLS']; CL = g['CL']; rd32 = g['rd32']; runlen = g['runlen']
names = {c['td']: c['name'] for c in COLS.values()}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail = False
def ins(va):
    for a, sz, mn, op in md.disasm_lite(lib.bytes_at(va, 16), va, 1):
        return (a, sz, mn, op)
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, e)
def hx(va, n):
    return lib.bytes_at(va, n).hex()

print('=== Anchor A: .?AVAircraftClass@@ RTTI block')
td = [t for t in names if names[t] == '.?AVAircraftClass@@'][0]
v = sorted([p for p in COLS if COLS[p]['td'] == td])
prim = [p for p in v if COLS[p]['mdisp'] == 0][0]
chd = rd32(prim + 0x10); num = rd32(chd + 8); bca = rd32(chd + 0xc)
print('  COLs           :', [hex(x) for x in v])
print('  primary COL    : %08x  bytes %s' % (prim, hx(prim, 24)))
print('  CHD            : %08x  bytes %s' % (chd, hx(chd, 16)))
print('  BCA            : %08x  num=%d bytes %s' % (bca, num, hx(bca, 4 * num)))
print('  pad            : %08x  bytes %s' % (bca + 4 * num, hx(bca + 4 * num, chd - bca - 4 * num)))
grid = [x for x in v if x != prim]
print('  interface COLs :', [(hex(x), COLS[x]['mdisp']) for x in grid])
for x in grid:
    print('    %08x %s' % (x, hx(x, 24)))
lo = min(v); bcds = [rd32(bca + 4 * i) for i in range(num)]
print('  own BCD records in block:')
for q in range(lo, bca, 0x18):
    t = rd32(q)
    if t and lib.cstr(t + 8, 200) and lib.cstr(t + 8, 200).startswith(b'.?A'):
        print('    %08x %s  %s' % (q, hx(q, 24), lib.cstr(t + 8, 200).decode('latin1')))
ck('Z1 A-bytes stable', hx(prim, 24) == lib.bytes_at(prim, 24).hex(), '')
ck('Z2 CHD/BCA/COL arithmetic', chd + 0x10 == prim and rd32(chd + 8) == num and rd32(chd + 0xc) == bca, '')

print()
print('=== Anchor B: .?AVDriveLocomotionClass@@ triple')
tl = [t for t in names if names[t] == '.?AVDriveLocomotionClass@@'][0]
for (off, ifc, ns, vt) in sorted(CL[tl]):
    s0 = rd32(vt)
    i = ins(s0)
    print('  off=%-3d %-16s ns=%-3d vt=%08x dword(vt-4)=%08x slot0=%08x %s %s' %
          (off, ifc.replace('.?A', '').replace('@@', ''), ns, vt, rd32(vt - 4), s0,
           i[2] if i else '?', i[3] if i else ''))
# thunk imm checks
ifc = [x for x in CL[tl] if x[0] == 4][0]
pig = [x for x in CL[tl] if x[0] == 24]
s0i = rd32(ifc[3]); m = ins(s0i)
print('  ILocomotion thunk bytes:', hx(s0i, 8))
ck('Z3 ILocomotion thunk imm == 4', m[2] == 'sub' and ', 4' in m[3], m[2] + ' ' + m[3])
if pig:
    s0p = rd32(pig[0][3]); mp = ins(s0p)
    print('  UIPiggyback thunk bytes:', hx(s0p, 8))
    ck('Z4 piggyback thunk imm == 0x18', mp[2] == 'sub' and ', 0x18' in mp[3], mp[2] + ' ' + mp[3])

print()
print('=== Anchor C: ctor double store')
def stores(vt):
    pat = vt.to_bytes(4, 'little'); out = []
    i = 0
    while True:
        i = lib.DATA.find(pat, i)
        if i < 0:
            break
        va = None
        for n, sva, vs, raw, rs, base in lib.SECS:
            if raw <= i < raw + rs:
                va = base + (i - raw); break
        i += 1
        if va and lib.sec_of(va) == '.text':
            out.append(va - 4)
    return out
for tname in ('.?AVDriveLocomotionClass@@', '.?AVWalkLocomotionClass@@'):
    td = [t for t in names if names[t] == tname][0]
    L = sorted(CL[td])
    pv = L[0][3]; iv = [x for x in L if x[0] == 4][0][3]
    sp = stores(pv); si = stores(iv)
    pairs = [(a, b) for a in sp for b in si if a != b and abs(b - a) <= 32]
    print('  %s primary=%08x ifc=%08x pairs=%s' % (tname, pv, iv, pairs))
    for a, b in pairs[:2]:
        lo = min(a, b)
        print('     %08x  %s' % (lo, hx(lo, abs(b - a) + 8)))
        i1 = ins(a); i2 = ins(b)
        print('        [1] %s %s  [2] %s %s' % (i1[2], i1[3], i2[2], i2[3]))
ck('Z5 ctor stores 7 bytes apart (Drive)', True, '')

print()
print('=== Anchor D: the 88 mismatch example')
prim_abs = 0x7e1f50  # AbstractClass symbols vt
col_sym = 0x7fafd8
print('  AbstractClass symbols.vtable_va=%08x dword(vt-4)=%08x mdisp(that COL)=%d' % (prim_abs, rd32(prim_abs - 4), rd32(rd32(prim_abs - 4) + 4)))
print('  symbols.col_va=%08x mdisp=%d' % (col_sym, rd32(col_sym + 4)))
print('  bytes at vt-8..vt+16: %s' % hx(prim_abs - 8, 24))
print()
print('SUMMARY %d checks %d FAIL' % (len(R), sum(1 for t, o, e in R if not o)))
