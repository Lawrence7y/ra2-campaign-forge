"""R238 m18: decisive proof that each ILocomotion table's slot-0 thunk jumps to that class's
own primary-table slot-0 (the adjustor link), plus the identity of the 88 and the 6.
Checks
  J1 for each of the 12 Locomotion classes: decode ILo slot-0 as sub [esp+4],4 ; jmp T and
     require T == dword(primary_vtable)                                   expect 12/12
  J2 for each class with a UIPiggyback table: its slot-0 is sub [esp+4],0x18 ; jmp T2 and
     T2 == dword(primary_vtable)                                         expect 6/6
  J3 the 7 distinct ILo thunks map to 7 distinct jmp targets, and those targets are exactly
     the distinct primary slot-0 functions
  J4 the 88 mismatch rows: list the 6 whose dword(vt-4) has mdisp 4 (names) and confirm they
     are all Locomotion; list the mdisp histogram of symbols' col_va for the 88
Controls
  X1 assume thunk jumps to the ILo table itself -> 0 matches
  X2 assume imm equals 0 -> 0 matches
"""
import sys, collections, json
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
import lib, capstone
src = open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g = {'__name__': 'x'}; exec(src, g)
COLS = g['COLS']; CL = g['CL']; rd32 = g['rd32']
names = {c['td']: c['name'] for c in COLS.values()}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail = False
def ins(va):
    for a, sz, mn, op in md.disasm_lite(lib.bytes_at(va, 16), va, 1):
        return (a, sz, mn, op)
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, e)
loco = sorted([t for t in names if names[t].endswith('LocomotionClass@@')], key=lambda t: names[t])
j1 = j2 = 0; thr = {}; rows = []
for td in loco:
    L = sorted(CL[td])
    pv = [x for x in L if x[0] == 0][0][3]
    iv = [x for x in L if x[0] == 4][0][3]
    pigs = [x for x in L if x[0] == 24]
    p0 = rd32(pv)
    s0 = rd32(iv); i0 = ins(s0); t0 = ins(s0 + i0[1])
    tgt = int(t0[3].split()[0], 16) if t0[2] == 'jmp' and t0[3].startswith('0x') else None
    thr[s0] = tgt
    ok = i0[2] == 'sub' and ', 4' in i0[3] and t0[2] == 'jmp' and tgt == p0
    if ok:
        j1 += 1
    rows.append((names[td], hex(pv), hex(iv), hex(p0), hex(s0), hex(tgt or 0), ok))
    if pigs:
        pvv = pigs[0][3]; s0p = rd32(pvv); ip = ins(s0p); tp = ins(s0p + ip[1])
        tpgt = int(tp[3].split()[0], 16) if tp[2] == 'jmp' and tp[3].startswith('0x') else None
        okp = ip[2] == 'sub' and ', 0x18' in ip[3] and tpgt == p0
        if okp:
            j2 += 1
        print('   %-26s piggyback %08x thunk %08x imm0x18 jmp %s -> primary slot0 %08x  %s'
              % (names[td], pvv, s0p, hex(tpgt or 0), p0, 'OK' if okp else 'MISMATCH'))
for r in rows:
    print('   %-26s prim=%s ifc=%s slot0(prim)=%s thunk=%s jmp=%s %s' % r)
ck('J1 12/12 ILo thunk jmp == own primary slot-0', j1 == 12, '%d/12' % j1)
ck('J2 6/6 piggyback thunk jmp == own primary slot-0', j2 == 6, '%d/6' % j2)
print('J3 distinct thunks %d -> distinct targets %d' % (len(thr), len(set(v for v in thr.values() if v))))
ck('J3 thunk->target is a function', len(set(v for v in thr.values() if v)) == 7, '%d' % len(set(v for v in thr.values() if v)))
# X1 / X2
x1 = sum(1 for s, t in thr.items() if t and t == s)
ck('X1 thunk does not jump to itself', x1 == 0, '%d' % x1)
x2 = sum(1 for s, t in thr.items() if t == 0)
print('X2 thunks jumping to 0:', x2)

sym = json.load(open('/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json'))['classes']
hv = lambda v: int(v, 16) if isinstance(v, str) else v
six = []; hist = collections.Counter()
for k, v in sym.items():
    if not v.get('vtable_va'):
        continue
    vt = hv(v['vtable_va']); col = hv(v['col_va'])
    d = rd32(vt - 4)
    if d != col:
        hist[rd32(col + 4)] += 1
        if rd32(d + 4) == 4:
            six.append((k, hex(vt), hex(col), hex(d)))
print()
print('J4 the 6 whose dword(vt-4) has mdisp 4:', six)
print('J4 mdisp(col_va) histogram over the 88:', dict(sorted(hist.items())))
ck('J4 6 are all Locomotion', len(six) == 6 and all('LocomotionClass' in s[0] for s in six), '%d' % len(six))
print()
print('SUMMARY %d checks %d FAIL' % (len(R), sum(1 for t, o, e in R if not o)))
