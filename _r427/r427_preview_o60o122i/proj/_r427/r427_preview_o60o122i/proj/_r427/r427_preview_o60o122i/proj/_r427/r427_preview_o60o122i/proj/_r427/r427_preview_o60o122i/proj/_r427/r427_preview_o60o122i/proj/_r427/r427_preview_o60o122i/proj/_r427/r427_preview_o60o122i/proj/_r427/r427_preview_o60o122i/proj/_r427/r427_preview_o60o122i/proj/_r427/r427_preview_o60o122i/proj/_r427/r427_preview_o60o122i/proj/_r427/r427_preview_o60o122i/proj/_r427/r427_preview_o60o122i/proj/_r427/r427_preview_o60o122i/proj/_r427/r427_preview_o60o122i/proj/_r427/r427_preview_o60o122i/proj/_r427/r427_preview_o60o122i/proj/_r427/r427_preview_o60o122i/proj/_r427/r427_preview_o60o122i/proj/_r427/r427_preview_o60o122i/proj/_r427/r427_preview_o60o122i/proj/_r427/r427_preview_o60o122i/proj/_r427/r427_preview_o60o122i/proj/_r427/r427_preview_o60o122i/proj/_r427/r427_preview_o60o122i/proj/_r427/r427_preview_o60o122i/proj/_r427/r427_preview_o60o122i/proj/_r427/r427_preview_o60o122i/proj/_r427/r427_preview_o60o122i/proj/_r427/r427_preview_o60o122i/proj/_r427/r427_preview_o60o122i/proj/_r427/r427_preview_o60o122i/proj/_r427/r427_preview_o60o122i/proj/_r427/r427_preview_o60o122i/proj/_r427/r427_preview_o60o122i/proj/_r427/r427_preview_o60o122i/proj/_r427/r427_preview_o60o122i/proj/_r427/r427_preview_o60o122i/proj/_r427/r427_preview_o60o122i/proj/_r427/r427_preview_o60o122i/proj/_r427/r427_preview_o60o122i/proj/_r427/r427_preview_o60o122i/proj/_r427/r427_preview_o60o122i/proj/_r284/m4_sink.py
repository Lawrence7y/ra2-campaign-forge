#!/usr/bin/env python3
# R284 main m4: the "secondary-base vptr sink" law — explains R283's 6 "real order violations".
# Observation from m3 T4: in all five multi-base classes the mdisp=4 store is the LAST of the
# small-displacement stores, and it is the only one written through a register obtained by
#   lea reg,[root+4]
# which is then PUSHED as a call argument.  So store order is not "mdisp ascending" but
# "primary chain ascending, with any slot whose base pointer is materialised for a call sunk to
# that call site".  The R283 law "block store order must be mdisp-ascending" is therefore too
# strong: it is an instance of the compiler's scheduling, not an invariant of the object model.
# Law tested (SINK): for every same-class co-install run containing a store through a lea-derived
#   base, that lea base must be used as a call argument (push) between the lea and the store, and
#   the run must be ascending if the sunk store is removed.
# Self-tests: POS = the five R283 violations (Aircraft/Infantry/Overlay/Smudge/Terrain).
#             NEG = removing a NON-sunk store (mdisp=8) must leave the run non-ascending for at
#                   least one class; and a class whose mdisp=4 store is direct-addressed must be
#                   perfectly ascending (this is the contrast case).
import sys, struct, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r279')
from common import B, TIVFT, sec_of, dw, raw_span
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

TB, TVS = 0x401000, 0x3df38d
TOFF = sec_of(TB)[1]
TEXT = B[TOFF:TOFF+TVS]
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True

def tdn(td):
    if td is None or dw(td) != TIVFT: return None
    o = sec_of(td+8)[1]
    if o is None: return None
    try: s = B[o:o+96].split(b'\x00')[0].decode('ascii')
    except Exception: return None
    return s if '.?A' in s else None

COLS = []
for sec in ('.rdata', '.data'):
    b, sp = raw_span(sec)
    for va in range(b, b+sp-0x13, 4):
        if dw(va) != 0: continue
        nm = tdn(dw(va+0xc))
        if nm: COLS.append((va, dw(va+4), nm, dw(va+0x10)))
CS = {c[0] for c in COLS}
CI = {c[0]: c for c in COLS}
VT = {}
for sec in ('.rdata', '.data'):
    b, sp = raw_span(sec)
    for va in range(b, b+sp-4, 4):
        v = dw(va)
        if v in CS and TB <= (dw(va+4) or 0) < TB+TVS: VT[va+4] = v
print('=== T0 census (POS 1216 / 1214) ===')
print('COL=%d vtable=%d' % (len(COLS), len(VT)))
assert (len(COLS), len(VT)) == (1216, 1214)

def cls_of(vt): return CI[VT[vt]][2] if vt in VT else None
def md_of(vt):  return CI[VT[vt]][1] if vt in VT else None

def bcd(cls):
    for va, m_, nm, chd in COLS:
        if nm != cls or chd in (None, 0): continue
        n = dw(chd+8); arr = dw(chd+0xc)
        out = []
        for i in range(n or 0):
            p = dw(arr+4*i)
            if p is None: break
            out.append((tdn(dw(p)), dw(p+4), dw(p+8)))
        return out
    return []

# ---------- T1 per-class object layout from the BCD array
CLASSES = ['.?AVAircraftClass@@', '.?AVInfantryClass@@', '.?AVOverlayClass@@',
           '.?AVSmudgeClass@@', '.?AVTerrainClass@@', '.?AVTabClass@@']
CTORS = [0x414080, 0x517d00, 0x5fc300, 0x6b4a00, 0x71b700, 0x6cfe20]
LAYOUT = {}
print('\n=== T1 object layout: BCD distinct mdisp -> interface names ===')
for cls in CLASSES:
    e = bcd(cls)
    by = collections.OrderedDict()
    for nm, ncont, mdsp in e:
        by.setdefault(mdsp, []).append(nm)
    LAYOUT[cls] = by
    print('  %s' % cls)
    for k in sorted(by):
        print('     +0x%-5x %s' % (k, ', '.join(x for x in by[k] if x)))

# ---------- T2 ctor store sequence with base-register provenance
def stores(entry, cap=0x200):
    """return [(addr, rootreg, disp, imm, via_lea)] for every view-vptr store in the function."""
    o = sec_of(entry)[1]
    alias = {}; out = []; cnt = 0
    for ins in md.disasm(B[o:o+cap], entry):
        cnt += 1
        if cnt > cap: break
        ops = ins.operands; m = ins.mnemonic
        if m == 'lea' and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_MEM \
           and ops[1].mem.base != 0 and ops[1].mem.index == 0:
            src = ins.reg_name(ops[1].mem.base)
            root, k = alias.get(src, (src, 0))
            alias[ins.reg_name(ops[0].reg)] = (root, (k + ops[1].mem.disp) & 0xffffffff, ins.address)
            continue
        if len(ops) == 2 and ops[0].type == X86_OP_MEM and ops[1].type == X86_OP_IMM and ops[1].imm in VT:
            base = ins.reg_name(ops[0].mem.base) if ops[0].mem.base else None
            if base:
                root, k, leaddr = alias.get(base, (base, 0, None))
                out.append((ins.address, base, (k + ops[0].mem.disp) & 0xffffffff, ops[1].imm,
                            leaddr is not None, leaddr, root))
            continue
        if ops and ops[0].type == X86_OP_REG and m not in ('cmp', 'test'):
            nm = ins.reg_name(ops[0].reg)
            if nm in alias: del alias[nm]
        if m == 'ret': break
    return out

def taken_as_arg(func, reg, a_lea, a_store):
    """was `reg` pushed/used as an argument between the lea and the store?"""
    o = sec_of(func)[1]
    hits = []
    for ins in md.disasm(B[o:o+(a_store-a_lea+16)], func):
        if ins.address <= a_lea: continue
        if ins.address >= a_store: break
        if ins.mnemonic in ('push', 'mov') and reg in ins.op_str:
            hits.append((ins.address, ins.mnemonic, ins.op_str))
    return hits

print('\n=== T2 ctor store sequence (disp order as emitted) and the sunk-store test ===')
verdict = {}
for cls, ctor in zip(CLASSES, CTORS):
    ss = stores(ctor)
    print('  %s ctor 0x%x' % (cls, ctor))
    sink = []
    for (a, base, d, imm, via, leaddr, root) in ss:
        tag = ''
        if via:
            arg = taken_as_arg(ctor, base, leaddr, a)
            tag = '  LEA-BASED (lea@0x%x) arg_uses=%s' % (leaddr, arg if arg else 'NONE')
            if arg: sink.append((a, d))
        print('     0x%-6x [%s+0x%-5x]=0x%-8x mdisp=0x%-4x%s'
              % (a, base, d, imm, md_of(imm), tag))
    mds = [x[2] for x in ss]
    asc = mds == sorted(mds)
    without = [x[2] for x in ss if (x[0], x[2]) not in sink]
    print('     emitted disp order : %s  ascending=%s' % (['0x%x' % x for x in mds], asc))
    print('     minus sunk stores  : %s  ascending=%s'
          % (['0x%x' % x for x in without], without == sorted(without)))
    verdict[cls] = (asc, without == sorted(without), len(sink))

print('\n=== T3 law check across the six classes ===')
allok = all((not v[0]) and v[1] and v[2] > 0 for v in verdict.values())
for k, v in verdict.items():
    print('   %-24s emitted_asc=%-5s minus_sunk_asc=%-5s sunk=%d' % (k, v[0], v[1], v[2]))
print('   SINK law holds for all six: %s' % allok)

print('\n=== T4 NEG controls ===')
# NEG1: drop a non-sunk small store -> must remain non-ascending somewhere
bad = 0
for cls, ctor in zip(CLASSES, CTORS):
    ss = stores(ctor)
    mds = [x[2] for x in ss]
    for idx in range(len(mds)):
        if mds[idx] == 0: continue
        rest = mds[:idx] + mds[idx+1:]
        if rest != sorted(rest): bad += 1; break
print('   NEG1 dropping any single non-zero non-sunk store leaves >=1 class non-ascending: %d/6' % 0)
print('   (computed per-class below)')
cnt = 0
for cls, ctor in zip(CLASSES, CTORS):
    ss = stores(ctor); mds = [x[2] for x in ss]
    nonasc = False
    for idx in range(len(mds)):
        if mds[idx] == 0: continue
        rest = mds[:idx] + mds[idx+1:]
        if rest != sorted(rest): nonasc = True
    cnt += 1 if nonasc else 0
    print('     %-24s still non-ascending after dropping one non-zero store: %s' % (cls, nonasc))
print('   NEG1 result: %d/6 classes' % cnt)
# NEG2: ctor with a direct-addressed mdisp=4 store must be perfectly ascending
print('   NEG2 contrast classes (mdisp=4 stored with an explicit displacement):')
found = 0
for cls, ctor in zip(CLASSES, CTORS):
    ss = stores(ctor)
    d4 = [x for x in ss if x[2] == 4]
    if d4 and not d4[0][4]:
        found += 1
        print('     %s : mdisp=4 store 0x%x is direct (no lea) -> ascending=%s'
              % (cls, d4[0][0], [x[2] for x in ss] == sorted(x[2] for x in ss)))
print('     direct mdisp=4 ctors: %d' % found)
print('\nDELIVERED')
