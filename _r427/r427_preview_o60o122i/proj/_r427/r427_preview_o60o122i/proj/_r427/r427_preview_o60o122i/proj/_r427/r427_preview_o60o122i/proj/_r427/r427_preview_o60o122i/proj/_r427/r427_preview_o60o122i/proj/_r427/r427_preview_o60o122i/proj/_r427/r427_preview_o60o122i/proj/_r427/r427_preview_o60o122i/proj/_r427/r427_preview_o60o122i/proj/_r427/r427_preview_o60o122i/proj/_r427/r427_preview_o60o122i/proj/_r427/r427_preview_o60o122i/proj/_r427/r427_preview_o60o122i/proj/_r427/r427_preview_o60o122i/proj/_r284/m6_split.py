#!/usr/bin/env python3
# R284 main m6: why are 50 same-class co-install runs non-ascending?
# m5 showed the dominant shape is [0,4,8,12, 0,4,8,12] — i.e. the four views installed TWICE in a
# row.  Two rival explanations:
#   H-OBJ : two different objects are constructed in the same function (base register re-materialised
#           between the two passes) -> the "ascending law" is scoped to ONE object, not one function.
#   H-SCAN: my run extractor simply fails to break where the emitter breaks (ret / branch target).
# Distinguishing observation: between pass 1's last store and pass 2's first store, is the store
#   base register RE-WRITTEN (mov/lea/pop into it) or is it unchanged?
# Self-tests: POS = AircraftClass 0x41408a run must resolve as H-OBJ (its 0x6c0 store is followed by
#                  a re-materialised edi for the second object) or be listed as UNEXPLAINED.
#             NEG = ignoring base-register rewrites must leave >=40 of the 50 unexplained.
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

# ---- does any instruction between two addresses rewrite `basereg`, or is there a ret/branch?
def between(a0, a1, basereg):
    o = sec_of(a0)[1]
    ev = {'write': [], 'ret': [], 'jmp': [], 'call': []}
    for ins in det.disasm(B[o:o+(a1-a0)], a0):
        if ins.address <= a0: continue
        if ins.address >= a1: break
        if ins.mnemonic in ('ret', 'retn'): ev['ret'].append(ins.address)
        if ins.mnemonic.startswith('j'): ev['jmp'].append((ins.address, ins.mnemonic, ins.op_str))
        if ins.mnemonic == 'call': ev['call'].append(ins.address)
        ops = ins.operands
        if ops and ops[0].type == X86_OP_REG and ins.mnemonic not in ('cmp', 'test') \
           and ins.reg_name(ops[0].reg) == basereg:
            ev['write'].append((ins.address, ins.mnemonic, ins.op_str))
    return ev

runs = []
cur = [sites[0]]
for s in sites[1:]:
    prev = cur[-1]
    if cls_of(s[3]) == cls_of(prev[3]) and (s[0]-prev[0]) <= 0x40:
        cur.append(s)
    else:
        runs.append(cur); cur = [s]
runs.append(cur)
runs = [r for r in runs if len(r) >= 2]
nonasc = [r for r in runs if [md_of(x[3]) for x in r] != sorted(md_of(x[3]) for x in r)]
print('runs=%d nonascending=%d' % (len(runs), len(nonasc)))

# ---- split each non-ascending run at the point where the store base register is rewritten
print('\n=== T1 non-ascending runs split by base-register re-materialisation ===')
hobj = 0; unexplained = []; det_rows = []
for r in nonasc:
    cuts = []
    for k in range(len(r)-1):
        a0, base0 = r[k][0], r[k][1]
        a1 = r[k+1][0]
        ev = between(a0, a1, base0)
        if ev['write'] or ev['ret'] or ev['jmp']:
            cuts.append((k, ev))
    mds = [md_of(x[3]) for x in r]
    segs = []
    st = 0
    for (k, ev) in cuts:
        segs.append(mds[st:k+1]); st = k+1
    segs.append(mds[st:])
    segs = [s for s in segs if s]
    ok = all(s == sorted(s) for s in segs)
    if ok: hobj += 1
    else: unexplained.append((r[0][0], cls_of(r[0][3]), mds, segs))
    det_rows.append((r, mds, segs, ok, cuts))
print('H-OBJ (split at base rewrite / ret / branch -> every segment ascending): %d / %d'
      % (hobj, len(nonasc)))
print('UNEXPLAINED: %d' % len(unexplained))
for x in unexplained[:20]:
    print('   0x%x %-40s mds=%s segs=%s' % (x[0], x[1], [hex(v) for v in x[2]], [[hex(v) for v in s] for s in x[3]]))

print('\n=== T2 the split evidence for the AircraftClass run ===')
for (r, mds, segs, ok, cuts) in det_rows:
    if r[0][0] == 0x41408a:
        print('  run start 0x%x  mds=%s' % (r[0][0], [hex(v) for v in mds]))
        for (a, base, disp, imm) in r:
            print('    0x%x [%s+0x%x] %s mdisp=0x%x' % (a, base, disp, cls_of(imm), md_of(imm)))
        for (k, ev) in cuts:
            print('    cut after site#%d: writes=%s ret=%s jmp=%s call=%s'
                  % (k, ev['write'], ev['ret'], ev['jmp'], ev['call']))
        print('  segs=%s all ascending=%s' % ([[hex(v) for v in s] for s in segs], ok))

print('\n=== T3 NEG: ignore base rewrites (split only at ret) ===')
hobj_ret = 0
for r in nonasc:
    mds = [md_of(x[3]) for x in r]
    cuts = []
    for k in range(len(r)-1):
        ev = between(r[k][0], r[k+1][0], r[k][1])
        if ev['ret']: cuts.append(k)
    segs = []; st = 0
    for k in cuts: segs.append(mds[st:k+1]); st = k+1
    segs.append(mds[st:])
    if all(s == sorted(s) for s in segs if s): hobj_ret += 1
print('  split at ret only: %d / %d explained (must be far fewer)' % (hobj_ret, len(nonasc)))
print('  NEG passes: %s' % (hobj_ret < hobj))

print('\n=== T4 the R283 six: which non-ascending runs are they ===')
for a in (0x41408a, 0x517d9d, 0x5fc38f, 0x6b4a5c, 0x71b7bc, 0x6cfe6e):
    hit = [r for r in runs if any(x[0] == a for x in r)]
    if not hit:
        print('  0x%x : not in any run' % a); continue
    r = hit[0]
    mds = [md_of(x[3]) for x in r]
    print('  0x%-6x run 0x%x %s mds=%s nonasc=%s'
          % (a, r[0][0], cls_of(r[0][3]), [hex(v) for v in mds], mds != sorted(mds)))
print('\nDELIVERED')
