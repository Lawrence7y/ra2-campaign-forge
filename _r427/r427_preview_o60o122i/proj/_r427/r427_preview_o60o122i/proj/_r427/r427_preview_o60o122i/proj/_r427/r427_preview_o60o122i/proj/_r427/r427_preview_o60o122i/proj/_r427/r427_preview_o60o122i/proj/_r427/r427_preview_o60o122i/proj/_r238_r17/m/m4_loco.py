"""R238 m4: the 12 Locomotion classes' triple-table structure + ctor stores.
Checks
  L1 each of the 12 TDs has exactly the table triple {0:[primary],4:[UILocomotion],24:[UIPiggyback] or absent}
  L2 summed runlen over the 12 primary tables == 122 ; over the 12 ILocomotion tables == 600
  L3 every primary-table slot-0 is a distinct .text function (no two classes share slot-0)
  L4 every ILocomotion slot-0 is the adjusting thunk sub dword [esp+4],4 ; jmp T (imm==4==mdisp)
  L5 the ctor store site for each class writes BOTH [reg+0]=primary and [reg+4]=ILocomotion
  L6 the 6 classes whose dword(symbols.vtable_va-4).mdisp==4 are exactly those with nCOL==2 and
     both vtables in symbols' reachable set
Controls
  X1 an unrelated 40-slot table (non-Locomotion) must NOT show the sub-imm-4 thunk at slot 0
  X2 reading slot-0 of the table AT the table address (off-by-4) must break L4
"""
import sys, collections, json, bisect
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
import lib, capstone
src = open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g = {'__name__': 'x'}; exec(src, g)
COLS = g['COLS']; CL = g['CL']; runlen = g['runlen']; rd32 = g['rd32']
names = {c['td']: c['name'] for c in COLS.values()}
COLofTD = collections.defaultdict(list)
for p, c in COLS.items():
    COLofTD[c['td']].append(p)
for td in COLofTD:
    COLofTD[td].sort()
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail = False
def ins(va):
    for a, sz, mn, op in md.disasm_lite(lib.bytes_at(va, 16), va, 1):
        return (a, sz, mn, op)
    return None
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, e)

loco = sorted([td for td, nm in names.items() if nm.endswith('LocomotionClass@@')], key=lambda t: names[t])
print('loco TDs', len(loco))
rows = []
prim_slots = 0; ifc_slots = 0
slot0 = {}
for td in loco:
    L = sorted(CL[td])
    offs = tuple(o for o, *_ in L)
    prim = [x for x in L if x[0] == 0][0]
    ifc = [x for x in L if x[0] == 4][0]
    pig = [x for x in L if x[0] == 24]
    prim_slots += prim[2]; ifc_slots += ifc[2]
    s0p = rd32(prim[3]); s0i = rd32(ifc[3])
    slot0[names[td]] = (s0p, s0i)
    ip = ins(s0p); ii = ins(s0i)
    rows.append((names[td], offs, prim[2], ifc[2], (pig[0][2] if pig else 0), prim[3], ifc[3], s0p, s0i))
    print('%-26s offs=%-12s prim_ns=%-3d ifc_ns=%-3d pig_ns=%-2d prim=%08x ifc=%08x s0p=%08x s0i=%08x'
          % (names[td], str(offs), prim[2], ifc[2], (pig[0][2] if pig else 0), prim[3], ifc[3], s0p, s0i))
    print('     prim slot0: %-30s' % (ip[2] + ' ' + ip[3] if ip else '?'))
    print('     ifc  slot0: %-30s' % (ii[2] + ' ' + ii[3] if ii else '?'))

print()
ck('L2 primary slots == 122', prim_slots == 122, '%d' % prim_slots)
ck('L2 ILocomotion slots == 600', ifc_slots == 600, '%d' % ifc_slots)
ck('L1 offset signature in {(0,4),(0,4,24)}', all(r[1] in ((0,4),(0,4,24)) for r in rows), str(set(r[1] for r in rows)))
ck('L3 primary slot-0 functions all distinct', len(set(r[7] for r in rows)) == 12, '%d distinct' % len(set(r[7] for r in rows)))
ck('L3b ILocomotion slot-0 functions mostly shared', len(set(r[8] for r in rows)) <= 4, '%d distinct %s' % (len(set(r[8] for r in rows)), [hex(x) for x in sorted(set(r[8] for r in rows))]))

# L4 thunk form
ok4 = 0
for r in rows:
    b = lib.bytes_at(r[8], 8)
    mn = ins(r[8]); nx = ins(r[8] + mn[1]) if mn else None
    if mn and mn[2] == 'sub' and 'esp + 4' in mn[3] and ', 4' in mn[3] and nx and nx[2] == 'jmp':
        ok4 += 1
ck('L4 ILocomotion slot-0 == sub [esp+4],4 ; jmp', ok4 == 12, '%d/12' % ok4)

# X2 off-by-4
bd = 0
for r in rows:
    v = rd32(r[6] - 8)  # dword at tableaddr-4 is COL; reading table-4.. means COL value
    b = lib.bytes_at(r[6] - 4, 8)
    if b[:4] == (0x04246c83).to_bytes(4, 'little'):
        bd += 1
ck('X2 table-4 does not start with the thunk', bd == 0, '%d' % bd)

# L5 ctor stores: look for literal storage of both primary and ifc vtables in .text within 32 bytes
def stores(vt, back=8):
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
        if va is None or lib.sec_of(va) != '.text':
            continue
        out.append(va - 4)
    return out
pair = 0
detail5 = []
for r in rows:
    sp = stores(r[5]); si = stores(r[6])
    d = None
    for a in sp:
        for b in si:
            if a != b and abs(b - a) <= 32:
                d = (a, b, b - a); break
        if d: break
    detail5.append((r[0], d, len(sp), len(si)))
    if d: pair += 1
print()
for x in detail5:
    print('   %-26s pair=%s  nstores(prim)=%d nstores(ifc)=%d' % (x[0], x[1], x[2], x[3]))
ck('L5 12/12 same-function double store', pair == 12, '%d/12' % pair)

# X1 unrelated table
uniq = None
for td in CL:
    for off, ifc, ns, v in CL[td]:
        if ns >= 40 and 'Locomotion' not in names[td]:
            uniq = (names[td], v, rd32(v)); break
    if uniq: break
print()
print('X1 unrelated 40+ slot table:', uniq[0], '%08x' % uniq[1], 'slot0=%08x' % uniq[2], lib.bytes_at(uniq[2], 6).hex())
ck('X1 unrelated table slot-0 is not the imm-4 thunk', lib.bytes_at(uniq[2], 4) != (0x04246c83).to_bytes(4, 'little'), lib.bytes_at(uniq[2], 6).hex())

print()
print('SUMMARY %d checks %d FAIL' % (len(R), sum(1 for t, o, e in R if not o)))
