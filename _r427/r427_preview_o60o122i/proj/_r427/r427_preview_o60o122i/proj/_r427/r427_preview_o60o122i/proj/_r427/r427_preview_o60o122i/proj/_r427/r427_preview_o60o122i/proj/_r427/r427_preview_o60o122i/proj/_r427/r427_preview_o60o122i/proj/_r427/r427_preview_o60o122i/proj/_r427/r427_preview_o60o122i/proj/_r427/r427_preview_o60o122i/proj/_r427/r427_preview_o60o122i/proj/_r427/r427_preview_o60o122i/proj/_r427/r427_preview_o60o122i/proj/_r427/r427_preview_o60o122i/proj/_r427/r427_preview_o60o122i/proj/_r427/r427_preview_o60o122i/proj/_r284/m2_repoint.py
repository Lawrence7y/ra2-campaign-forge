#!/usr/bin/env python3
# R284 main m2: "interface re-point law" — the unified explanation for BOTH R283 anomalies
#   (134 DEGENERATE same-disp double installs) AND (6 descending-order "violations").
# Hypothesis H2: when a vptr store at displacement K is immediately over-written at the SAME K,
#   the FIRST store installs the *base interface's own* vtable (COL class == the base interface)
#   and the SECOND installs the *derived* class's view vtable at that same offset.
#   Corollary: descending mdisp order happens when the base interface subobject slot is written
#   before the derived primary vptr, i.e. base-ctor-body-then-derived is the normal ctor order,
#   not a violation of any "ascending" law.
# Distinguishing observation: for each double store, is TD1 (first store's class) a member of the
#   BCD array of TD2's CHD (i.e. a base class of the second)? H2 predicts yes for ~all of them.
# Self-tests: POS = TabClass 0x6cfe3c/0x6cfe6e must show TD1=.?AVINoticeSink@@, TD2=.?AVTabClass@@
#             and INoticeSink must be in TabClass's BCD array.
#             NEG = reversing the pair order must make the base-membership test fail for >=1 case;
#             and a random (non-adjacent) pair must fail far more often.
import sys, struct, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r279')
from common import B, SECS, TIVFT, sec_of, dw, raw_span
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

TB, TVS = 0x401000, 0x3df38d
TOFF = sec_of(TB)[1]
TEXT = B[TOFF:TOFF+TVS]
lite = Cs(CS_ARCH_X86, CS_MODE_32)
det = Cs(CS_ARCH_X86, CS_MODE_32); det.detail = True

def in_text(v): return v is not None and TB <= v < TB+TVS
def tdn(td):
    if td is None or dw(td) != TIVFT: return None
    o = sec_of(td+8)[1]
    if o is None: return None
    try: s = B[o:o+96].split(b'\x00')[0].decode('ascii')
    except Exception: return None
    return s if '.?A' in s else None

# ---- census
COLS = []
for sec in ('.rdata', '.data'):
    b, sp = raw_span(sec)
    for va in range(b, b+sp-0x13, 4):
        if dw(va) != 0: continue
        nm = tdn(dw(va+0xc))
        if nm: COLS.append((va, dw(va+4), nm, dw(va+0x10)))
CS = {c[0] for c in COLS}
COLINFO = {c[0]: c for c in COLS}
VT = {}
for sec in ('.rdata', '.data'):
    b, sp = raw_span(sec)
    for va in range(b, b+sp-4, 4):
        v = dw(va)
        if v in CS:
            nv = dw(va+4)
            if in_text(nv): VT[va+4] = v
CHD = {c[3] for c in COLS if c[3] not in (None, 0)}
print('=== T0 census (POS 1216 / 1214 / 954) ===')
print('COL=%d vtable=%d CHD_nonnull=%d' % (len(COLS), len(VT), len(CHD)))
assert (len(COLS), len(VT), len(CHD)) == (1216, 1214, 954)

def bases_of_class(tdname):
    """set of class names appearing in the BCD array of any COL whose pTD is tdname."""
    out = set()
    for va, md_, nm, chd in COLS:
        if nm != tdname or chd in (None, 0): continue
        n = dw(chd+8); arr = dw(chd+0xc)
        if n is None or arr is None or not (1 <= n <= 4096): continue
        for i in range(n):
            p = dw(arr+4*i)
            if p is None: break
            out.add(tdn(dw(p)))
    return out

BASES = {nm: bases_of_class(nm) for (_, _, nm, _) in COLS}
print('  TabClass bases: %s' % sorted(x for x in BASES['.?AVTabClass@@'] if x)[:8])

# ---- find every "store of a view vtable" in .text with raw C7 pattern (fast), grouped by function
# first get candidate sites via C7 mod!=3 reg=0 and imm in VT
cand = []
i = 0; n = len(TEXT)
while True:
    i = TEXT.find(b'\xc7', i)
    if i < 0: break
    if i+7 <= n:
        modrm = TEXT[i+1]; mod = modrm >> 6; reg = (modrm >> 3) & 7; rm = modrm & 7
        if reg == 0 and mod != 3:
            p = i+2
            if rm == 4: p += 1
            if mod == 0 and rm == 5: p += 4
            elif mod == 1: p += 1
            elif mod == 2: p += 4
            if p+4 <= n:
                imm = struct.unpack_from('<i', TEXT, p)[0] & 0xffffffff
                if imm in VT: cand.append(TB+i)
    i += 1
print('\nC7 vptr-store candidate sites: %d' % len(cand))

# function entries: calls + vtable slots + section start (same as m8)
CT = set()
pos = 0
while pos < len(TEXT):
    for addr, size, mnem, op in lite.disasm_lite(TEXT[pos:pos+0x10000], TB+pos):
        if mnem == 'call' and op.startswith('0x'):
            t = int(op, 16)
            if in_text(t): CT.add(t)
    pos += 0x10000
VS = set()
for vt in VT:
    for k in range(300):
        s = dw(vt+4*k)
        if not in_text(s): break
        VS.add(s)
import bisect
ENT = sorted(CT | VS | {TB})
def entry_of(a):
    k = bisect.bisect_right(ENT, a)-1
    return ENT[k] if k >= 0 else TB

def analyse(f, cap=0x1400):
    """decode from f; return list of (addr, root, disp, imm) for every vptr store, normalising lea chains."""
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
            base = ops[0].mem.base
            if base != 0 and ops[0].mem.index == 0:
                bn = ins.reg_name(base)
                root, k = alias.get(bn, (bn, 0))
                rec.append((ins.address, root, (k + ops[0].mem.disp) & 0xffffffff, ops[1].imm))
                continue
        if ops and ops[0].type == X86_OP_REG and m not in ('cmp', 'test'):
            nm = ins.reg_name(ops[0].reg)
            if nm in alias: del alias[nm]
    return rec

# ---- collect same-disp double stores (the R283 DEGENERATE population)
FUNCS = sorted({entry_of(a) for a in cand})
print('functions scanned: %d' % len(FUNCS))
doubles = []      # (func, root, disp, imm1, addr1, imm2, addr2)
adjacent = 0
for f in FUNCS:
    rec = analyse(f)
    last = {}     # (root,disp) -> rec index
    for idx, (a, root, disp, imm) in enumerate(rec):
        key = (root, disp)
        if key in last:
            j = last[key]
            a0, _, _, imm0 = rec[j]
            doubles.append((f, root, disp, imm0, a0, imm, a))
        last[key] = idx
print('\n=== T1 same-displacement double stores (R283 DEGENERATE population) ===')
print('double stores found: %d  (R283 baseline DEGENERATE blocks: 134)' % len(doubles))
c = collections.Counter(d[2] for d in doubles)
print('by displacement: %s' % [(hex(k), v) for k, v in sorted(c.items())][:12])

# ---- H2 test on the doubles: is TD1 a base of TD2?
def cls_of(vt):
    col = VT.get(vt)
    return COLINFO[col][2] if col else None
ok = 0; bad = [] ; same = 0
for (f, root, disp, imm0, a0, imm1, a1) in doubles:
    c1, c2 = cls_of(imm0), cls_of(imm1)
    if c1 == c2:
        same += 1
        continue
    if c1 in BASES.get(c2, set()): ok += 1
    else: bad.append((f, root, disp, c1, c2, a0, a1))
print('\n=== T2 H2: first-store class is a BASE of second-store class ===')
print('  different-class pairs: %d  base-membership TRUE: %d  FALSE: %d  same-class: %d'
      % (len(doubles)-same, ok, len(bad), same))
for x in bad[:15]:
    print('   FAIL func 0x%x root=%s disp=0x%x %s -> %s sites 0x%x/0x%x' % x)

# ---- NEG controls
print('\n=== T3 negative controls ===')
print('  NEG1 reversed pair order (TD2 is base of TD1?): %d of %d'
      % (sum(1 for (f, root, disp, i0, a0, i1, a1) in doubles
             if cls_of(i1) in BASES.get(cls_of(i0), set()) and cls_of(i1) != cls_of(i0)),
         len(doubles)))
rnd_ok = 0; rnd_n = 0
for i in range(0, len(doubles)-1, 2):
    c1 = cls_of(doubles[i][3]); c2 = cls_of(doubles[i+1][5])
    if c1 and c2 and c1 != c2:
        rnd_n += 1
        if c1 in BASES.get(c2, set()): rnd_ok += 1
print('  NEG2 mismatched (non-paired) combinations: %d/%d base-membership true' % (rnd_ok, rnd_n))
print('  POS  TabClass ctor pair: 0x6cfe3c imm=0x7e1fbc (%s) then 0x6cfe6e imm=0x7edfac (%s); INoticeSink in TabClass bases = %s'
      % (cls_of(0x7e1fbc), cls_of(0x7edfac), cls_of(0x7e1fbc) in BASES.get(cls_of(0x7edfac), set())))

# ---- T4 the 6 R283 descending cases: is the final store the primary (mdisp 0)?
print('\n=== T4 R283 six descending cases: mdisp sequence recomputed ===')
for f in (0x414080, 0x517d00, 0x5fc300, 0x6b4a00, 0x71b700, 0x6cfe20):
    rec = analyse(f)
    if not rec: continue
    print('  func 0x%x stores: %s' % (f, [(hex(a), hex(d), cls_of(i), hex(VT[i] and COLINFO[VT[i]][1] or 0)) for (a, r, d, i) in rec][:8]))
print('\nDELIVERED')
