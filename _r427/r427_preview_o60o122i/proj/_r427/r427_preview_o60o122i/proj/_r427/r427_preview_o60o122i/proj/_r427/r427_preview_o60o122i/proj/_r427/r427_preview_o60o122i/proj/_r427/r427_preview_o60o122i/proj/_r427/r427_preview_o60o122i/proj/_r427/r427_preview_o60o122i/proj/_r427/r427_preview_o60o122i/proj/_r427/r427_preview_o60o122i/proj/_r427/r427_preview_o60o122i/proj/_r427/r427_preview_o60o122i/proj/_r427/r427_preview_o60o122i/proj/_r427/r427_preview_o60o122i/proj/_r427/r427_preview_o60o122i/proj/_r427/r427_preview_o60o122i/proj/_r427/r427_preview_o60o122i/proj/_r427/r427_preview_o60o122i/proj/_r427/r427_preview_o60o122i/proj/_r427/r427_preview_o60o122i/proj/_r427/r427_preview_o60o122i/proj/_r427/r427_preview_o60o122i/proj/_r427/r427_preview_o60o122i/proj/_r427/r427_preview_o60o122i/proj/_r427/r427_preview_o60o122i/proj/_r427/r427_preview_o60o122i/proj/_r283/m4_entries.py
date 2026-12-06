#!/usr/bin/env python3
# R283 main m4: full function-entry set = call targets (e8) UNION vtable slot values UNION
# jmp targets reached from slots. Then locate each IFlyControl install site inside a function,
# extract guards (cmp/test) between entry and site, and list ALL other vptr stores in that function.
import sys, struct, collections, json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from common import B, SECS, TIVFT, sec_of, dw, raw_span
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

TB, TVS = 0x401000, 0x3df38d
TOFF = sec_of(TB)[1]
TEXT = B[TOFF:TOFF+TVS]
lite = Cs(CS_ARCH_X86, CS_MODE_32)
det  = Cs(CS_ARCH_X86, CS_MODE_32); det.detail = True

def in_text(v): return v is not None and TB <= v < TB+TVS
def read(va, n):
    o = sec_of(va)[1]
    return None if o is None else B[o:o+n]

def tdn(td):
    if td is None or dw(td) != TIVFT: return None
    o = sec_of(td+8)[1]
    if o is None: return None
    r = B[o:o+96].split(b'\x00')[0]
    try: s = r.decode('ascii')
    except Exception: return None
    return s if '.?A' in s else None

# --- COL / vtable census (self-test anchors: 1216 / 1214 / 954)
COLS = []
for sec in ('.rdata', '.data'):
    b, sp = raw_span(sec)
    for va in range(b, b+sp-0x13, 4):
        if dw(va) != 0: continue
        nm = tdn(dw(va+0xc))
        if nm: COLS.append((va, dw(va+4), nm, dw(va+0x10)))
CS = {c[0] for c in COLS}
VT = {}
VTSLOTS = collections.Counter()
for sec in ('.rdata', '.data'):
    b, sp = raw_span(sec)
    for va in range(b, b+sp-4, 4):
        v = dw(va)
        if v in CS:
            nv = dw(va+4)
            if in_text(nv):
                vt = va+4
                VT[vt] = (v, dw(v+4), tdn(dw(v+0xc)))
                # walk slots until a non-code dword
                for k in range(200):
                    s = dw(vt+4*k)
                    if not in_text(s): break
                    VTSLOTS[s] += 1
print('SELFTEST COLS=%d VT=%d  (expect 1216 / 1214)' % (len(COLS), len(VT)))
CHD = {c[3] for c in COLS}
print('SELFTEST CHD=%d (expect 954)' % len(CHD))

# --- call targets
CT = set()
CH = 0x10000
pos = 0
while pos < len(TEXT):
    for addr, size, mnem, op in lite.disasm_lite(TEXT[pos:pos+CH], TB+pos):
        if mnem == 'call' and op.startswith('0x'):
            t = int(op, 16)
            if in_text(t): CT.add(t)
    pos += CH
print('call targets %d, vtable slots (code) %d, union %d' % (len(CT), len(VTSLOTS), len(CT | set(VTSLOTS))))

ENTRIES = sorted(CT | set(VTSLOTS) | {TB})
import bisect
def entry_of(site):
    i = bisect.bisect_right(ENTRIES, site) - 1
    return ENTRIES[i] if i >= 0 else TB

SITES = [0x413da2, 0x4140a4, 0x41b4fb]
print('\n=== per-site function attribution ===')
res = {}
for s in SITES:
    f = entry_of(s)
    # sanity: decoding from f must land on every instruction boundary; check it reaches s exactly
    b = read(f, s - f + 32)
    ok = False
    for ins in det.disasm(b, f):
        if ins.address == s: ok = True; break
        if ins.address > s: break
    print('site 0x%x -> entry 0x%x  (anchored=%s, len_to_site=%d)' % (s, f, ok, s - f))
    res[s] = (f, ok)

print('\ndistinct entries:', [hex(v[0]) for v in res.values()], 'count=', len({v[0] for v in res.values()}))

# --- guards + co-located vptr stores, per function
def store_sites_in(f, limit=0x4000):
    """linear decode from f collecting C7 /0 stores whose imm is a vtable VA, plus cmp/test/jcc."""
    b = read(f, limit)
    out_st, out_cmp, out_j = [], [], []
    n = 0
    for ins in det.disasm(b, f):
        out_all = None
        n += 1
        m = ins.mnemonic
        if m == 'ret' or m == 'retn':
            # keep going: inlined tails exist; but stop after 3 rets
            out_j.append((ins.address, ins.bytes.hex(), 'RET', 0))
        if m == 'c7' or (m == 'mov' and len(ins.operands) == 2 and ins.operands[0].type == X86_OP_MEM
                         and ins.operands[1].type == X86_OP_IMM and ins.operands[1].imm in VT):
            if len(ins.operands) == 2 and ins.operands[1].type == X86_OP_IMM:
                imm = ins.operands[1].imm
                if imm in VT:
                    op = ins.operands[0]
                    if op.type == X86_OP_MEM:
                        base = ins.reg_name(op.mem.base) if op.mem.base else ''
                        out_st.append((ins.address, ins.bytes.hex(), base, op.mem.disp & 0xffffffff, imm, VT[imm][1], VT[imm][2]))
        if m in ('cmp', 'test'):
            ops = []
            for op in ins.operands:
                if op.type == X86_OP_MEM:
                    bs = ins.reg_name(op.mem.base) if op.mem.base else ''
                    ops.append('M[%s+0x%x]' % (bs, op.mem.disp & 0xffffffff))
                elif op.type == X86_OP_IMM: ops.append('I0x%x' % op.imm)
                elif op.type == X86_OP_REG: ops.append('R:' + ins.reg_name(op.reg))
            out_cmp.append((ins.address, ins.bytes.hex(), m, ' '.join(ops)))
        if m != 'jmp' and m.startswith('j') and ins.operands and ins.operands[-1].type == X86_OP_IMM:
            out_j.append((ins.address, ins.bytes.hex(), m, ins.operands[-1].imm))
        if n > 3000: break
    return out_st, out_cmp, out_j

for s in SITES:
    f = res[s][0]
    st, cmp_, j = store_sites_in(f)
    print('\n--- func 0x%x (contains site 0x%x) ---' % (f, s))
    print('  vptr stores in func (first 20):')
    for x in st[:20]:
        print('   0x%x %-22s [%s+0x%x] <- 0x%x  mdisp=%s %s' % (x[0], x[1], x[2], x[3], x[4], x[5], x[6]))
    print('  cmp/test before site:')
    for c in [x for x in cmp_ if x[0] < s]:
        print('   0x%x %-10s %s %s' % c)
    print('  jcc before site:')
    for x in [x for x in j if x[0] < s and x[2] != 'RET']:
        print('   0x%x %-14s %s 0x%x' % x)
