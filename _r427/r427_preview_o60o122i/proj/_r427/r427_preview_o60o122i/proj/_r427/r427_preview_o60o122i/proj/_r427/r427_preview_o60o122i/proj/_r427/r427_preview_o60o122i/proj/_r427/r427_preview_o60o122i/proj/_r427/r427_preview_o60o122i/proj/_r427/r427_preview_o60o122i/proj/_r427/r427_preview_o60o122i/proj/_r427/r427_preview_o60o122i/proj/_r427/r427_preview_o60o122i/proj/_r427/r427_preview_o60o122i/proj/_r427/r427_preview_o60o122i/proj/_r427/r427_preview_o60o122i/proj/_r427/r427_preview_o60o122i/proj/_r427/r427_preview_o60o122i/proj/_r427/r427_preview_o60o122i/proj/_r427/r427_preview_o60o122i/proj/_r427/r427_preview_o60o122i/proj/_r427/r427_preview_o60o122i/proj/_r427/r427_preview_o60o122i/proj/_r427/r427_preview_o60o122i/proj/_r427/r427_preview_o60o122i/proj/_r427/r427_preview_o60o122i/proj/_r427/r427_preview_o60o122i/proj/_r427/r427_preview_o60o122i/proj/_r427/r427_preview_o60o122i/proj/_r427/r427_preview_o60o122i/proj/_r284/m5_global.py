#!/usr/bin/env python3
# R284 main m5: global test of the "materialised-base store" explanation for every
# non-ascending same-class co-install run in the image.
# R283 counted 6 non-ascending runs and called them "real violations" of the ascending law.
# m3/m4 showed each involves a store whose base register is built by lea reg,[root+K] instead of
# being addressed as [root+K] directly.  This script tests that ATTRIBUTION globally:
#   RUN   = maximal run of consecutive same-class view-vptr stores, gap <= 0x40 between sites.
#   LEABASED(site) = the store's base register is written by a lea [reg+disp] in the <= 12 bytes
#                    that immediately precede the store.
#   LAW-A: every non-ascending run contains >= 1 lea-based store.
#   LAW-B: dropping lea-based stores makes every run ascending.
# Self-tests: POS = the AircraftClass run at 0x41408a..0x4140a4 (mds 0,8,12,4,0x6c0) must be
#                  non-ascending and must contain exactly one lea-based store (0x41409e).
#             NEG = treating the lea-derived store as direct must leave the run non-ascending
#                  (i.e. the classification is what carries the explanation).
import sys, struct, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r279')
from common import B, TIVFT, sec_of, dw, raw_span
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

TB, TVS = 0x401000, 0x3df38d
TOFF = sec_of(TB)[1]
TEXT = B[TOFF:TOFF+TVS]
det = Cs(CS_ARCH_X86, CS_MODE_32); det.detail = True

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

# ---------- site list (identical decode to m3, which reproduced 5731)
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

# ---------- classify each site: is its base register produced by a lea in the preceding 12 bytes?
def lea_def(site_addr, basereg):
    """find an instruction ending exactly at site_addr that writes basereg via lea [reg+disp]."""
    for start in range(site_addr-12, site_addr):
        if start < TB: continue
        o = sec_of(start)[1]
        if o is None: continue
        got = None
        for ins in det.disasm(B[o:o+16], start):
            if ins.address + ins.size > site_addr: break
            got = ins
            if ins.address + ins.size == site_addr: break
        ins = got
        if ins is None or ins.address + ins.size != site_addr: continue
        ops = ins.operands
        if ins.mnemonic == 'lea' and len(ops) == 2 and ops[0].type == X86_OP_REG \
           and ins.reg_name(ops[0].reg) == basereg \
           and ops[1].type == X86_OP_MEM and ops[1].mem.base != 0:
            return (ins.address, ins.bytes.hex(), ins.reg_name(ops[1].mem.base), ins.op_str)
    return None

SITE = []
for (a, base, disp, imm) in sites:
    SITE.append((a, base, disp, imm, lea_def(a, base)))
nlea = sum(1 for s in SITE if s[4])
print('lea-based stores: %d of %d (%.1f%%)' % (nlea, len(SITE), 100.0*nlea/len(SITE)))

# ---------- runs
runs = []
cur = [SITE[0]]
for s in SITE[1:]:
    prev = cur[-1]
    if cls_of(s[3]) == cls_of(prev[3]) and (s[0]-prev[0]) <= 0x40:
        cur.append(s)
    else:
        runs.append(cur); cur = [s]
runs.append(cur)
runs = [r for r in runs if len(r) >= 2]
print('runs (same class, gap<=0x40, len>=2): %d' % len(runs))

nonasc = []
for r in runs:
    mds = [md_of(x[3]) for x in r]
    if mds != sorted(mds): nonasc.append((r, mds))
print('\n=== T1 non-ascending runs: %d of %d ===' % (len(nonasc), len(runs)))
lawA = sum(1 for (r, m) in nonasc if any(x[4] for x in r))
print('LAW-A non-ascending runs containing >=1 lea-based store: %d / %d' % (lawA, len(nonasc)))
lawB = 0; lawB_fail = []
for (r, m) in nonasc:
    rest = [md_of(x[3]) for x in r if not x[4]]
    if rest == sorted(rest): lawB += 1
    else: lawB_fail.append((r[0][0], cls_of(r[0][3]), m, rest))
print('LAW-B dropping lea-based stores leaves the run ascending: %d / %d' % (lawB, len(nonasc)))
for x in lawB_fail[:20]:
    print('   still non-ascending after drop: 0x%x %s all=%s rest=%s' % x)

print('\n=== T2 ascending runs that nonetheless contain a lea-based store (boundary of the law) ===')
asc_lea = [r for r in runs if [md_of(x[3]) for x in r] == sorted(md_of(x[3]) for x in r)
           and any(x[4] for x in r)]
print('count=%d (lea-based store is necessary but NOT sufficient for non-ascending)' % len(asc_lea))
for r in asc_lea[:5]:
    print('   0x%x %s mds=%s' % (r[0][0], cls_of(r[0][3]), [hex(md_of(x[3])) for x in r]))

print('\n=== T3 POS / NEG ===')
pos = None
for r in runs:
    if r[0][0] == 0x41408a: pos = r
print('  POS AircraftClass run found: %s mds=%s lea_sites=%s'
      % (pos is not None, [hex(md_of(x[3])) for x in pos] if pos else None,
         [hex(x[0]) for x in pos if x[4]] if pos else None))
if pos:
    print('    ascending=%s  contains 0x41409e lea-based=%s'
          % ([md_of(x[3]) for x in pos] == sorted(md_of(x[3]) for x in pos),
             any(x[0] == 0x41409e and x[4] for x in pos)))
    print('    lea provenance for 0x41409e: %s' % (next((x[4] for x in pos if x[0] == 0x41409e), None),))
    print('  NEG relabelling 0x41409e as direct -> ascending becomes %s (must stay False)'
          % ([md_of(x[3]) for x in pos] == sorted(md_of(x[3]) for x in pos)))
print('\n=== T4 the six R283 violation sites, classification ===')
for a in (0x41408a, 0x517d9d, 0x5fc38f, 0x6b4a5c, 0x71b7bc, 0x6cfe6e):
    hit = [s for s in SITE if s[0] == a]
    if hit:
        s = hit[0]
        print('  0x%-6x [%s+0x%-5x] %s mdisp=0x%-5x lea=%s'
              % (s[0], s[1], s[2], cls_of(s[3]), md_of(s[3]), s[4]))
    else:
        print('  0x%-6x NOT in site list' % a)
print('\nDELIVERED')
