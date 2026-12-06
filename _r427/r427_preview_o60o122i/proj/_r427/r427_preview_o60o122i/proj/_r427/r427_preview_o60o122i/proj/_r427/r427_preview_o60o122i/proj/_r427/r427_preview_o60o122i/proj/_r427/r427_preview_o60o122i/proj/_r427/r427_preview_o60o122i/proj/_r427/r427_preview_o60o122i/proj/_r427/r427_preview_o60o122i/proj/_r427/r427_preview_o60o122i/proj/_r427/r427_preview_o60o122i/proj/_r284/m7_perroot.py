#!/usr/bin/env python3
# R284 main m7: the per-OBJECT ascending law (root-normalised) and the +4-late shape.
# m6 result: 571 raw same-class runs, 50 non-ascending; 44 of the 50 disappear once you cut at a
# base-register rewrite / ret / branch (two objects constructed in one function).
# The 6 survivors are exactly R283's six "real violations".
# This script states and tests the corrected law:
#   LAW-R (per object): within one function and one root object (after folding lea reg,[root+K]),
#     the view-vptr stores are ascending in mdisp EXCEPT the mdisp == +4 slot, which is emitted
#     after the mdisp == +8 slot whenever its base pointer is materialised by lea reg,[root+4].
# Verification: for each surviving violation, list the six (class, mdisp sequence, +4 store addr,
#     the lea that produced its base) and check (a) 4 comes after 8, (b) the +4 base is lea-derived.
# Self-tests: POS = the five multi-base classes + TabClass.
#             NEG1 = swapping the +4 store earlier (simulated order) makes the run ascending, so the
#                    shape claim is falsifiable and not vacuous.
#             NEG2 = any block whose +4 store is direct-addressed must be strictly ascending; count
#                    such blocks in the whole image (R283 claimed 40 lawful blocks still have a
#                    lea-derived 4-store; we recount and report the true number).
import sys, struct, collections, bisect
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r279')
from common import B, TIVFT, sec_of, dw, raw_span
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

TB, TVS = 0x401000, 0x3df38d
TOFF = sec_of(TB)[1]
TEXT = B[TOFF:TOFF+TVS]
det = Cs(CS_ARCH_X86, CS_MODE_32); det.detail = True
lite = Cs(CS_ARCH_X86, CS_MODE_32)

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

# function entries: call targets + vtable slot targets + section start
CT = set(); pos = 0
while pos < len(TEXT):
    for addr, size, mnem, op in lite.disasm_lite(TEXT[pos:pos+0x10000], TB+pos):
        if mnem == 'call' and op.startswith('0x'):
            t = int(op, 16)
            if TB <= t < TB+TVS: CT.add(t)
    pos += 0x10000
VS = set()
for vt in VT:
    for k in range(400):
        s = dw(vt+4*k)
        if s is None or not (TB <= s < TB+TVS): break
        VS.add(s)
ENT = sorted(CT | VS | {TB})
def entry_of(a):
    k = bisect.bisect_right(ENT, a)-1
    return ENT[k] if k >= 0 else TB
FUNCS = sorted({entry_of(s) for s in [0]}) # placeholder, real set below

# candidate store sites (same raw decode, 5731)
REGNAME = ['eax','ecx','edx','ebx','esp','ebp','esi','edi']
sites = []
i = 0; n = len(TEXT)
while True:
    i = TEXT.find(b'\xc7', i)
    if i < 0: break
    if i+7 <= n:
        m = TEXT[i+1]; mod = m >> 6; reg = (m >> 3) & 7; rm = m & 7
        if reg == 0 and mod != 3:
            c = i+2; rmn = rm
            if rm == 4:
                sib = TEXT[c]; rmn = sib & 7; c += 1
            if mod == 1: disp = struct.unpack_from('<b', TEXT, c)[0]; c += 1
            elif mod == 2: disp = struct.unpack_from('<i', TEXT, c)[0]; c += 4
            elif mod == 0 and rmn == 5: disp = struct.unpack_from('<i', TEXT, c)[0]; c += 4
            else: disp = 0
            if c+4 <= n:
                imm = struct.unpack_from('<I', TEXT, c)[0]
                if imm in VT:
                    sites.append((TB+i, REGNAME[rmn], disp & 0xffffffff, imm))
    i += 1
print('sites=%d (baseline 5731)' % len(sites))
assert len(sites) == 5731
FUNCS = sorted({entry_of(s[0]) for s in sites})
print('functions=%d' % len(FUNCS))

def analyse(f, cap=0x1400):
    o = sec_of(f)[1]
    if o is None: return []
    alias = {}; rec = []; cnt = 0
    for ins in det.disasm(B[o:o+cap], f):
        cnt += 1
        if cnt > 1400: break
        m = ins.mnemonic; ops = ins.operands
        if m == 'lea' and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_MEM \
           and ops[1].mem.base != 0 and ops[1].mem.index == 0:
            src = ins.reg_name(ops[1].mem.base)
            root, k = alias.get(src, (src, 0))
            alias[ins.reg_name(ops[0].reg)] = (root, (k + ops[1].mem.disp) & 0xffffffff)
            continue
        if len(ops) == 2 and ops[0].type == X86_OP_MEM and ops[1].type == X86_OP_IMM and ops[1].imm in VT:
            base = ins.reg_name(ops[0].mem.base) if ops[0].mem.base else None
            if base:
                root, k = alias.get(base, (base, 0))
                rec.append((ins.address, root, (k + ops[0].mem.disp) & 0xffffffff, ops[1].imm,
                            base != root))
            continue
        # NOTE: push/pop-free invalidation only.  push reg READS the register, it does not
        # write it, so the alias must survive (R284 bug: invalidating on push silently re-rooted
        # lea[esi+4]-derived stores to their own register and split real blocks).
        if ops and ops[0].type == X86_OP_REG and m not in ('cmp', 'test', 'push', 'call', 'jmp'):
            nm = ins.reg_name(ops[0].reg)
            if nm in alias: del alias[nm]
        if m == 'ret': break
    return rec

blocks = []
for f in FUNCS:
    rec = analyse(f)
    cur = []
    for t in rec:
        if cur and t[1] == cur[-1][1] and cls_of(t[3]) == cls_of(cur[-1][3]):
            cur.append(t)
        else:
            if len(cur) >= 2: blocks.append((f, cur))
            cur = [t]
    if len(cur) >= 2: blocks.append((f, cur))
print('per-root blocks (len>=2): %d  (R283 baseline 530)' % len(blocks))

asc = []; viol = []
for (f, b) in blocks:
    mds = [md_of(x[3]) for x in b]
    (asc if mds == sorted(mds) else viol).append((f, b, mds))
print('ascending=%d  non-ascending=%d' % (len(asc), len(viol)))

print('\n=== T1 the surviving per-object violations ===')
shape_ok = 0
for (f, b, mds) in viol:
    plus4 = [x for x in b if md_of(x[3]) == 4]
    plus8 = [x for x in b if md_of(x[3]) == 8]
    lea4 = plus4[0][4] if plus4 else None
    late = (plus4 and plus8 and plus4[0][0] > plus8[0][0])
    if late and lea4: shape_ok += 1
    print('  func 0x%-6x %-26s mds=%s  +4@0x%s lea_derived=%s  after_+8=%s'
          % (f, cls_of(b[0][3]), [hex(v) for v in mds],
             ('%x' % plus4[0][0]) if plus4 else 'none', lea4, late))
print('LAW-R shape (+4 store late AND lea-derived): %d / %d' % (shape_ok, len(viol)))

print('\n=== T2 blocks with a lea-derived +4 store that are nevertheless ascending ===')
bad4 = [(f, b, mds) for (f, b, mds) in asc if any(md_of(x[3]) == 4 and x[4] for x in b)] if asc and isinstance(asc[0], tuple) and len(asc[0]) == 3 else []
print('count=%d  (R283 claimed 40; report the real number)' % len(bad4))
for (f, b, mds) in bad4[:10]:
    print('   func 0x%x %s mds=%s' % (f, cls_of(b[0][3]), [hex(v) for v in mds]))

print('\n=== T3 NEG controls ===')
print('  NEG1 simulate moving the +4 store before the +8 store for each violation:')
ok1 = 0
for (f, b, mds) in viol:
    s = list(mds)
    try:
        i4 = s.index(4); i8 = s.index(8)
    except ValueError:
        continue
    del s[i4]
    if s == sorted(s): ok1 += 1
print('    becomes ascending after deleting the +4 store: %d / %d (shape claim is falsifiable)'
      % (ok1, len(viol)))
print('  NEG2 every block whose +4 store is DIRECT addressed must be ascending:')
direct4 = []
for (f, b) in blocks:
    mds = [md_of(x[3]) for x in b]
    if any(md_of(x[3]) == 4 and not x[4] for x in b):
        direct4.append((f, b, mds))
viol_direct = [x for x in direct4 if x[2] != sorted(x[2])]
print('    blocks with a direct +4 store: %d ; of those non-ascending: %d'
      % (len(direct4), len(viol_direct)))
for (f, b, mds) in viol_direct[:10]:
    print('      counter-example func 0x%x %s mds=%s' % (f, cls_of(b[0][3]), [hex(v) for v in mds]))
print('\nDELIVERED')
