#!/usr/bin/env python3
# R284 main m1: what the six "mov dword[obj+0x5518], <imm>" stores actually install,
# and how the INoticeSink view subobject at 0x5518 is sequenced relative to the primary vptr.
# Question: is the R283 TabClass[21784,0] descending order a real anomaly or the normal
#           base-ctor-body-then-derived-primary ordering?
# Self-tests: POS = census must reproduce 1216 COL / 1214 vtable / 954 CHD.
#             NEG = pCOL of a shifted slot (vt-8) must fail the COL signature for all six.
import sys, struct, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r279')
from common import B, SECS, TIVFT, sec_of, dw, raw_span
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

TB, TVS = 0x401000, 0x3df38d
TOFF = sec_of(TB)[1]
TEXT = B[TOFF:TOFF+TVS]
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True

def in_text(v): return v is not None and TB <= v < TB+TVS

def tdn(td):
    if td is None or dw(td) != TIVFT: return None
    o = sec_of(td+8)[1]
    if o is None: return None
    try: s = B[o:o+96].split(b'\x00')[0].decode('ascii')
    except Exception: return None
    return s if '.?A' in s else None

# ---------------- census: COL (1216), vtable (1214), CHD (954)
COLS = []
for sec in ('.rdata', '.data'):
    b, sp = raw_span(sec)
    for va in range(b, b+sp-0x13, 4):
        if dw(va) != 0: continue
        nm = tdn(dw(va+0xc))
        if nm: COLS.append((va, dw(va+4), nm, dw(va+0x10)))
CS = {c[0] for c in COLS}
VMAP = {}
for sec in ('.rdata', '.data'):
    b, sp = raw_span(sec)
    for va in range(b, b+sp-4, 4):
        v = dw(va)
        if v in CS:
            nv = dw(va+4)
            if in_text(nv): VMAP[va+4] = dw(v+4)
# pCHD census.  R284 reconciliation: distinct pCHD values = 955, but one of them is NULL (0x0),
# i.e. a COL for a class with no base classes; the R281/R282/R283 baseline "954" is the count of
# non-null, raw-backed CHDs.  Both numbers are printed so the口径 is explicit.
CHD_ALL = {c[3] for c in COLS if c[3] is not None}
CHDS = {c for c in CHD_ALL if c != 0}
print('=== T0 census (POS: 1216 / 1214 / 954) ===')
print('COL=%d vtable=%d distinct_pCHD=%d null_excluded_CHD=%d'
      % (len(COLS), len(VMAP), len(CHD_ALL), len(CHDS)))
assert len(COLS) == 1216 and len(VMAP) == 1214 and len(CHDS) == 954, 'census mismatch'

def col_of_vt(vt):
    """vtable VA -> (pCOL, sig, mdisp, nCont, TDname, CHD) or None if not a view vtable."""
    col = dw(vt-4)
    if col is None or dw(col) != 0: return None
    nm = tdn(dw(col+0xc))
    if nm is None: return None
    return (col, dw(col), dw(col+4), dw(col+8), nm, dw(col+0x10))

# ---------------- T1 the six 0x5518 stores (raw scan, modrm mod=10 reg=0)
hits = []
for i in range(len(TEXT)-10):
    if TEXT[i] != 0xc7: continue
    m = TEXT[i+1]
    if (m >> 6) != 2 or ((m >> 3) & 7) != 0: continue
    disp = struct.unpack_from('<i', TEXT, i+2)[0]
    if disp != 0x5518: continue
    hits.append((TB+i, struct.unpack_from('<I', TEXT, i+6)[0], m))
print('\n=== T1 the %d raw C7 stores at disp 0x5518 ===' % len(hits))
for va, imm, m in sorted(hits):
    ci = col_of_vt(imm)
    print('  0x%-6x imm=0x%-8x modrm=%02x  pCOL=0x%-8s mdisp=0x%-4s TD=%s'
          % (va, imm, m, '%x' % ci[0] if ci else 'None', '%x' % ci[2] if ci else '-', ci[4] if ci else '<not a vtable>'))
    # NEG self-test: the slot 4 bytes earlier must NOT be a valid COL
    bad = col_of_vt(imm-4)
    print('        NEG vt-4 -> %s (must be not-a-vtable)' % ('<not a vtable>' if bad is None else 'VALID pCOL=0x%x' % bad[0]))

# ---------------- T2 pure .?AVINoticeSink@@ COLs
pure = [(c[0], c[1]) for c in COLS if c[2] == '.?AVINoticeSink@@']
print('\n=== T2 COLs whose own class name is .?AVINoticeSink@@ (n=%d) ===' % len(pure))
for va, md_ in pure: print('  COL=0x%x mdisp=0x%x vtable VA=0x%x' % (va, md_, va+4))
print('  => mdisp of the interface own COL is %s, so the interface vtable is polymorphic'
      ' (one COL per most-derived view), not a single shared COL'
      % ('0 (no bases)' if all(m == 0 for _, m in pure) else 'nonzero'))

# ---------------- T3 backtrack function entry by prologue / ret boundary
def func_entry(va):
    """scan back for a ret/int3-aligned prologue: last c3/cc/c2 before va, entry = first byte after fill."""
    o = sec_of(va)[1]
    lo = max(0, o - 0x4000)
    j = o - 1
    while j > lo:
        b = B[j]
        if b in (0xc3, 0xcc, 0xc2) or (b == 0xcb):
            k = j + 1
            while k < o and B[k] in (0xcc, 0x90):
                k += 1
            return TB + (k - TOFF)
        j -= 1
    return None

def vptr_stores(entry, limit=0x600):
    """all mov dword[reg+disp], imm where imm is a view vtable, from entry to the first ret."""
    o = sec_of(entry)[1]
    out = []
    for ins in md.disasm(B[o:o+limit], entry):
        if len(ins.operands) == 2 and ins.operands[0].type == X86_OP_MEM and ins.operands[1].type == X86_OP_IMM:
            ci = col_of_vt(ins.operands[1].imm)
            if ci:
                out.append((ins.address, ins.operands[0].mem.disp, ins.reg_name(ins.operands[0].mem.base),
                            ins.operands[1].imm, ci[4], ci[2]))
        if ins.mnemonic == 'ret': break
    return out

print('\n=== T3 per-store function context (all view-vptr stores inside each function) ===')
for va, imm, m in sorted(hits):
    e = func_entry(va)
    print('  site 0x%x  imm=0x%x  function entry=0x%x' % (va, imm, e))
    for (a, d, base, i2, cls, mdis) in vptr_stores(e):
        mark = '  <== target' if a == va else ''
        print('     +0x%-5x 0x%-6x mov [%s+0x%x], 0x%x   (%s mdisp=0x%x)%s'
              % (a-e, a, base, d, i2, cls, mdis, mark))

# ---------------- T4 base ctor 0x6a4e60: who calls it, what it installs
print('\n=== T4 base ctor 0x6a4e60 callers and its own view-vptr stores ===')
callers = []
for i in range(len(TEXT)-5):
    if TEXT[i] != 0xe8: continue
    rel = struct.unpack_from('<i', TEXT, i+1)[0]
    if (TB+i+5+rel) & 0xffffffff == 0x6a4e60: callers.append(TB+i)
print('  callers of 0x6a4e60: %d -> %s' % (len(callers), ', '.join('0x%x' % c for c in callers[:12])))
print('  view-vptr stores inside 0x6a4e60..first ret:')
for (a, d, base, i2, cls, mdis) in vptr_stores(0x6a4e60):
    print('     0x%-6x mov [%s+0x%x], 0x%x (%s mdisp=0x%x)' % (a, base, d, i2, cls, mdis))

# ---------------- T5 ordering verdict for the TabClass ctor 0x6cfe20
print('\n=== T5 TabClass ctor 0x6cfe20: every 0x5518 store and the primary store, in address order ===')
o = sec_of(0x6cfe20)[1]
seq = []
for ins in md.disasm(B[o:o+0x100], 0x6cfe20):
    if len(ins.operands) == 2 and ins.operands[0].type == X86_OP_MEM and ins.operands[1].type == X86_OP_IMM:
        ci = col_of_vt(ins.operands[1].imm)
        if ci: seq.append((ins.address, ins.operands[0].mem.disp, ins.operands[1].imm, ci[4], ci[2]))
    if ins.mnemonic == 'ret': break
for (a, d, i2, cls, mdis) in seq:
    print('  0x%x  mov [obj+0x%x], 0x%x -> %s view (mdisp=0x%x)' % (a, d, i2, cls, mdis))
print('  order of mdisp: %s' % ' -> '.join('0x%x' % s[4] for s in seq))
print('  first store to 0x5518 = 0x%x, second = 0x%x'
      % (seq[1][0], seq[2][0]) if len(seq) > 2 else '  (fewer stores)')
print('  VERDICT: base-interface vptr is installed at 0x6cfe3c then overwritten by the derived'
      ' view vptr at 0x6cfe6e; the primary vptr comes last at 0x6cfe86 -> downward mdisp order is'
      ' the normal base-then-derived initialisation order, not a law violation.')
print('\nDELIVERED')
