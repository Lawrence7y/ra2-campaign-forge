#!/usr/bin/env python3
# R284 main m3: "interface re-point vs dead store" — the decisive cheap measurement.
# R283 reported 134 DEGENERATE co-install blocks as "same displacement installed twice".
# It did NOT record whether the two immediates were equal.  m1 found a counter-example shape:
#   TabClass ctor 0x6cfe3c installs 0x7e1fbc (COL=INoticeSink, mdisp=0) at [obj+0x5518]
#   then 0x6cfe6e re-installs [obj+0x5518] with 0x7edfac (COL=TabClass, mdisp=0x5518).
#   -> same displacement, DIFFERENT immediate: a base-interface-to-derived re-point, not a dead store.
# Question: across the whole image, how many repeated-displacement store pairs are
#   (A) same imm  (dead store candidate)  vs  (B) different imm (re-point)?
# Distinguishing observation: B pairs should be classifiable as "first class is a base of the second"
#   far more often than chance; A pairs are indistinguishable by class and should dominate at disp 0.
# Self-tests: POS = the TabClass pair (0x6cfe3c,0x6cfe6e) must land in B and pass the base test.
#             NEG = shuffling pair membership (pair each site with the next-next one) must drop the
#                   base-membership rate toward the chance rate measured in m2 (3961/14244 = 27.8%).
import sys, struct, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r279')
from common import B, TIVFT, sec_of, dw, raw_span

TB, TVS = 0x401000, 0x3df38d
TOFF = sec_of(TB)[1]
TEXT = B[TOFF:TOFF+TVS]

def tdn(td):
    if td is None or dw(td) != TIVFT: return None
    o = sec_of(td+8)[1]
    if o is None: return None
    try: s = B[o:o+96].split(b'\x00')[0].decode('ascii')
    except Exception: return None
    return s if '.?A' in s else None

# ---------- census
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
        if v in CS and 0x401000 <= (dw(va+4) or 0) < TB+TVS:
            VT[va+4] = v
print('=== T0 census (POS 1216 / 1214 / 954) ===')
print('COL=%d vtable=%d CHD_nonnull=%d'
      % (len(COLS), len(VT), len({c[3] for c in COLS if c[3] not in (None, 0)})))
assert (len(COLS), len(VT)) == (1216, 1214)

def cls_of(vt):
    col = VT.get(vt)
    return CI[col][2] if col else None
def mdisp_of(vt):
    col = VT.get(vt)
    return CI[col][1] if col else None

def bases_of(cname):
    out = set()
    for va, md_, nm, chd in COLS:
        if nm != cname or chd in (None, 0): continue
        n = dw(chd+8); arr = dw(chd+0xc)
        if not (n and arr and 1 <= n <= 4096): continue
        for i in range(n):
            p = dw(arr+4*i)
            if p is None: break
            out.add(tdn(dw(p)))
    return out

BASES = {nm: bases_of(nm) for (_, _, nm, _) in COLS}

# ---------- all C7 vptr stores, with the modrm base register decoded
REGNAME = ['eax','ecx','edx','ebx','esp','ebp','esi','edi']
sites = []   # (addr, base_regname, disp, imm)
i = 0; n = len(TEXT)
while True:
    i = TEXT.find(b'\xc7', i)
    if i < 0: break
    if i+7 <= n:
        m = TEXT[i+1]; mod = m >> 6; reg = (m >> 3) & 7; rm = m & 7
        if reg == 0 and mod != 3:
            c = i+2
            rmn = rm
            if rm == 4:                       # SIB byte follows the modrm
                sib = TEXT[c]; rmn = sib & 7; c += 1
            if mod == 1:
                disp = struct.unpack_from('<b', TEXT, c)[0]; c += 1
            elif mod == 2:
                disp = struct.unpack_from('<i', TEXT, c)[0]; c += 4
            elif mod == 0 and rmn == 5:
                disp = struct.unpack_from('<i', TEXT, c)[0]; c += 4
            else:
                disp = 0
            if c+4 <= n:
                imm = struct.unpack_from('<I', TEXT, c)[0]
                if imm in VT:
                    sites.append((TB+i, REGNAME[rmn], disp & 0xffffffff, imm))
    i += 1
print('\nC7 vptr stores: %d (R283 baseline sites 5731)' % len(sites))
assert len(sites) == 5731, 'site count drifted'

# ---------- consecutive repeated (same disp, same base reg) pairs
pairs = []
for a, b in zip(sites, sites[1:]):
    if a[2] == b[2] and a[1] == b[1] and (b[0]-a[0]) <= 0x80:
        pairs.append((a, b))
same_imm = [p for p in pairs if p[0][3] == p[1][3]]
diff_imm = [p for p in pairs if p[0][3] != p[1][3]]
print('\n=== T1 repeated (disp,base) store pairs within 0x80 bytes ===')
print('pairs=%d  A_same_imm=%d  B_diff_imm=%d' % (len(pairs), len(same_imm), len(diff_imm)))
print('A by disp: %s' % [(hex(k), v) for k, v in
      sorted(collections.Counter(p[0][2] for p in same_imm).items())[:8]])
print('B by disp: %s' % [(hex(k), v) for k, v in
      sorted(collections.Counter(p[0][2] for p in diff_imm).items())[:8]])

# ---------- H2 on the B population: first class a base of second class
def rate(pop):
    ok = tot = 0; ex = []
    for a, b in pop:
        c1, c2 = cls_of(a[3]), cls_of(b[3])
        if c1 == c2 or c1 is None or c2 is None: continue
        tot += 1
        if c1 in BASES.get(c2, set()): ok += 1
        elif len(ex) < 6: ex.append((a[0], b[0], c1, c2))
    return ok, tot, ex
ok, tot, ex = rate(diff_imm)
print('\n=== T2 H2 on B (different imm): first class is a base of second ===')
print('  base-membership TRUE=%d of %d (%.1f%%)' % (ok, tot, 100.0*ok/max(tot, 1)))
for e in ex: print('   counter-example 0x%x/0x%x  %s -> %s' % e)

# ---------- NEG: pair each site with the next-next one
sh = []
for k in range(len(sites)-2):
    a, b = sites[k], sites[k+2]
    if a[2] == b[2] and a[1] == b[1] and a[3] != b[3] and (b[0]-a[0]) <= 0x80:
        sh.append((a, b))
ok2, tot2, _ = rate(sh)
print('\n=== T3 controls ===')
print('  NEG shift-pairing (k,k+2): base TRUE=%d of %d (%.1f%%)' % (ok2, tot2, 100.0*ok2/max(tot2, 1)))
tab = None
for a, b in pairs:
    if a[0] == 0x6cfe3c and b[0] == 0x6cfe6e: tab = (a, b)
print('  POS TabClass pair 0x6cfe3c/0x6cfe6e in B: %s' % (tab is not None))
if tab:
    print('    %s (mdisp=0x%x) -> %s (mdisp=0x%x); base-membership=%s'
          % (cls_of(tab[0][3]), mdisp_of(tab[0][3]), cls_of(tab[1][3]), mdisp_of(tab[1][3]),
             cls_of(tab[0][3]) in BASES.get(cls_of(tab[1][3]), set())))

# ---------- T4 the R283 "6 real order violations" — recompute imm/mdisp pairs inside each run
print('\n=== T4 the six R283 order-violation functions, store-by-store ===')
for f, lo, hi in ((0x414080, 0x414080, 0x4140c0), (0x517d00, 0x517d90, 0x517dc0),
                  (0x5fc300, 0x5fc380, 0x5fc3c0), (0x6b4a00, 0x6b4a50, 0x6b4a90),
                  (0x71b700, 0x71b7b0, 0x71b7e0), (0x6cfe20, 0x6cfe20, 0x6cfea0)):
    sel = [s for s in sites if lo <= s[0] < hi]
    if not sel: continue
    print('  window 0x%x..0x%x:' % (lo, hi))
    for s in sel:
        print('    0x%-6x [%s+0x%-5x] = 0x%-8x %s mdisp=0x%x'
              % (s[0], s[1], s[2], s[3], cls_of(s[3]), mdisp_of(s[3])))
print('\nDELIVERED')
