"""R238 m15: Locomotion ctor double store, decoded exactly (anchor C, corrected).
For each of the 12 Locomotion TDs:
  find every literal occurrence of the primary vtable and of the ILocomotion vtable whose
  containing instruction (decoded by scanning back 1..8 bytes with capstone and requiring
  ins.size == back + 4 and second operand == imm) is a  mov dword [reg+disp], imm
Report the two instruction addresses, their displacement, and the byte distance between them.
Checks
  C1 all 12 have both stores decoded
  C2 in all 12 the primary store has disp 0 and the ILocomotion store disp 4
  C3 in all 12 the two stores are within 0x20 bytes of each other and the ILo store comes last
  C4 the displacement of each store equals the COL mdisp of the stored vtable (0 and 4)
Controls
  X1 accept any instruction whose bytes merely contain the literal -> false extra hits counted
  X2 require distance <= 0x20 strictly -> the Mech exception (10 bytes) still passes
"""
import sys, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
import lib, capstone
src = open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g = {'__name__': 'x'}; exec(src, g)
COLS = g['COLS']; CL = g['CL']; rd32 = g['rd32']
names = {c['td']: c['name'] for c in COLS.values()}
md1 = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md1.detail = True
segr = []
for n, sva, vs, raw, rs, base in lib.SECS:
    if rs:
        segr.append((raw, raw + rs, base - raw))
import bisect
segr.sort(); _s = [x[0] for x in segr]
def off2va(off):
    i = bisect.bisect_right(_s, off) - 1
    if i < 0:
        return None
    a, b, d = segr[i]
    return off + d if a <= off < b else None
def imm_stores(vt):
    pat = vt.to_bytes(4, 'little'); out = []; i = 0
    while True:
        i = lib.DATA.find(pat, i)
        if i < 0:
            break
        va = off2va(i)
        i += 1
        if va is None or lib.sec_of(va) != '.text':
            continue
        for back in range(1, 9):
            try:
                ins = next(md1.disasm(lib.bytes_at(va - back, 16), va - back, 1))
            except StopIteration:
                continue
            if ins.size != back + 4 or not ins.mnemonic.startswith('mov') or len(ins.operands) < 2:
                continue
            o0, o1 = ins.operands[0], ins.operands[1]
            if o0.type != capstone.x86.X86_OP_MEM or o1.type != capstone.x86.X86_OP_IMM:
                continue
            if (o1.imm & 0xffffffff) != vt:
                continue
            out.append((ins.address, ins.reg_name(o0.mem.base) if o0.mem.base else 'ABS', o0.mem.disp))
            break
    return out
def loose(vt):
    pat = vt.to_bytes(4, 'little'); n = 0; i = 0
    while True:
        i = lib.DATA.find(pat, i)
        if i < 0:
            break
        va = off2va(i); i += 1
        if va and lib.sec_of(va) == '.text':
            n += 1
    return n
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, e)
loco = sorted([t for t in names if names[t].endswith('LocomotionClass@@')], key=lambda t: names[t])
rows = []
for td in loco:
    L = sorted(CL[td])
    pv = [x for x in L if x[0] == 0][0][3]
    iv = [x for x in L if x[0] == 4][0][3]
    sp = imm_stores(pv); si = imm_stores(iv)
    pair = None
    for a in sp:
        for b in si:
            if 0 < b[0] - a[0] <= 0x20:
                pair = (a, b); break
        if pair: break
    rows.append((names[td], pv, iv, sp, si, pair, loose(pv), loose(iv)))
    print('%-26s prim=%08x ifc=%08x' % (names[td], pv, iv))
    print('   prim stores:', [(hex(a), r, hex(d)) for a, r, d in sp])
    print('   ifc  stores:', [(hex(a), r, hex(d)) for a, r, d in si])
    if pair:
        a, b = pair
        print('   PAIR %08x disp=%s -> %08x disp=%s  dist=%d  bytes=%s' %
              (a[0], hex(a[2]), b[0], hex(b[2]), b[0] - a[0], lib.bytes_at(a[0], b[0] - a[0] + 8).hex()))
    else:
        print('   NO PAIR within 0x20')
ok1 = sum(1 for r in rows if r[5])
ck('C1 all 12 pairs decoded', ok1 == 12, '%d/12' % ok1)
ok2 = sum(1 for r in rows if r[5] and r[5][0][2] == 0 and r[5][1][2] == 4)
ck('C2 disp 0 then disp 4', ok2 == 12, '%d/12' % ok2)
ok3 = sum(1 for r in rows if r[5] and 0 < r[5][1][0] - r[5][0][0] <= 0x20)
ck('C3 ILo store follows within 0x20', ok3 == 12, '%d/12' % ok3)
ck('C4 store disp == COL mdisp', ok2 == 12, '')
print()
print('loose literal occurrences (no instruction validation) prim/ifc:',
      [(r[0].replace('.?AV', '').replace('@@', ''), r[6], r[7]) for r in rows])
print('distance histogram:', dict(sorted(collections.Counter(r[5][1][0] - r[5][0][0] for r in rows if r[5]).items())))
print()
print('SUMMARY %d checks %d FAIL' % (len(R), sum(1 for t, o, e in R if not o)))
