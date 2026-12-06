"""R244 m16: diagnostics for m15's zero counts at disp 4/8, and the *valid* text-side test.
m15's per-displacement negative control was methodologically wrong: a displacement like 0x24
is shared by every class, so a global census cannot say anything about one (class, offset)
position. What .text CAN establish:
  X1 operand-parse coverage: how many vtable-immediate stores my regex missed
  X2 which of the 1214 vtables are actually referenced as an immediate by code, and how many
  X3 for the 5 dead types: is their TypeDescriptor name referenced anywhere (data or code)?
  X4 refutation of a strawman: "the 21 gaps are simply not emitted because those bases are
     never used polymorphically" -- test by checking the count of vtable immediates per class.
The primary (class,offset) evidence stays in .rdata/.data (m10 R2..R6: exhaustive COL scan).
"""
import sys, re, time, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib, capstone
t0 = time.time()
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, '|', e)

VTSET = {}
for c, vlist in VTS.items():
    for v in vlist: VTSET[v] = COLS[c]['td']
mdx = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); mdx.detail = False
lo, hi = lib.TEXT_VA0, lib.TEXT_VA0 + lib.TEXT[4]
rx = re.compile(r'^(?:dword ptr )?\[(e[a-z]{2})(?: \+ (0x[0-9a-f]+|[0-9]+))?\]$')
unparsed = []; byd = collections.Counter(); refs = collections.Counter()
stored_va = set(); tot = 0
va = lo
while va < hi:
    end = min(va + 0x10000, hi)
    o = lib.off_of(va)
    for a, sz, mn, ops in mdx.disasm_lite(lib.DATA[o:o + (end - va)], va):
        tot += 1
        if mn not in ('mov', 'push'): continue
        s = ops.replace(', ', ',').split(',')
        imms = []
        src = s[-1].strip() if s else ''
        if src.startswith('0x'):
            try: imms.append(int(src, 16))
            except ValueError: pass
        for imm in imms:
            if imm not in VTSET and imm - 4 not in VTSET: continue
            stored_va.add(imm if imm in VTSET else imm - 4)
            refs[VTSET[imm if imm in VTSET else imm - 4]] += 1
            if mn != 'mov' or len(s) != 2: continue
            m = rx.match(s[0].strip())
            if not m:
                if len(unparsed) < 12: unparsed.append((hex(a), s[0].strip(), hex(imm)))
                continue
            d = int(m.group(2), 16) if m.group(2) else 0
            byd[d] += 1
    va = end
print('X1 vtable-immediate operands found %d ; store targets parsed %d ; unparsed %d'
      % (sum(refs.values()), sum(byd.values()), len(unparsed)))
for u in unparsed: print('     UNPARSED', u)
print('X1b displacement census (top 12): %s' % byd.most_common(12))
print('X2 vtables referenced by code as an immediate: %d / %d' % (len(stored_va), len(VTSET)))
ck('X2 a large majority of vtables is code-referenced', len(stored_va) > 1000,
   '%d/%d' % (len(stored_va), len(VTSET)))
missing_vt = sorted(set(VTSET) - stored_va)
print('X2b vtables with NO code reference: %d' % len(missing_vt))
for v in missing_vt[:12]:
    cols = [c for c, vl in VTS if False] if False else None
    print('     %s  class=%s' % (hex(v), nm(VTSET[v])))

# X3 dead types' TypeDescriptor referenced anywhere?
DEAD = ['.?AVStageClass@@', '.?AVFlasherClass@@', '.?AVBounceClass@@', '.?AVCComObjectRootBase@ATL@@',
        '.?AV?$CComObjectRootEx@VCComMultiThreadModel@ATL@@@ATL@@']
byT = collections.defaultdict(list)
for p, c in COLS.items(): byT[c['name']].append(c)
allptd = {}
for X in P:
    for r in P[X]['recs']:
        if r['ptd']: allptd[nm(r['ptd'])] = r['ptd']
print('X3 dead types:')
for d in DEAD:
    td = allptd.get(d)
    cnt_rd = 0
    if td:
        needle = td.to_bytes(4, 'little')
        i = lib.DATA.find(needle)
        while i >= 0:
            cnt_rd += 1; i = lib.DATA.find(needle, i + 1)
    print('     %-56s td=%s dword-references-in-image=%d COLS=%d' % (d, hex(td) if td else None, cnt_rd, len(byT.get(d, []))))

# X4 per-class vtable-immediate store count vs number of COLs the class owns
per = collections.Counter()
for X in P: per[X] = 0
for c, n in refs.items(): per[c] += n
owncols = collections.Counter()
for c in COLS.values(): owncols[c['td']] += 1
no = [t for t in P if per[t] == 0]
print('X4 classes with zero code-referenced vtable immediately: %d' % len(no))
print('X4b classes whose COL count exceeds code refs: %d' % sum(1 for t in P if owncols[t] > per[t]))
print('X4c sum COLs %d ; sum code refs %d' % (sum(owncols.values()), sum(per.values())))
print('elapsed %.1fs' % (time.time()-t0))
print('\n%d assertions, %d FAIL' % (len(R), sum(1 for _, c2, _ in R if not c2)))
