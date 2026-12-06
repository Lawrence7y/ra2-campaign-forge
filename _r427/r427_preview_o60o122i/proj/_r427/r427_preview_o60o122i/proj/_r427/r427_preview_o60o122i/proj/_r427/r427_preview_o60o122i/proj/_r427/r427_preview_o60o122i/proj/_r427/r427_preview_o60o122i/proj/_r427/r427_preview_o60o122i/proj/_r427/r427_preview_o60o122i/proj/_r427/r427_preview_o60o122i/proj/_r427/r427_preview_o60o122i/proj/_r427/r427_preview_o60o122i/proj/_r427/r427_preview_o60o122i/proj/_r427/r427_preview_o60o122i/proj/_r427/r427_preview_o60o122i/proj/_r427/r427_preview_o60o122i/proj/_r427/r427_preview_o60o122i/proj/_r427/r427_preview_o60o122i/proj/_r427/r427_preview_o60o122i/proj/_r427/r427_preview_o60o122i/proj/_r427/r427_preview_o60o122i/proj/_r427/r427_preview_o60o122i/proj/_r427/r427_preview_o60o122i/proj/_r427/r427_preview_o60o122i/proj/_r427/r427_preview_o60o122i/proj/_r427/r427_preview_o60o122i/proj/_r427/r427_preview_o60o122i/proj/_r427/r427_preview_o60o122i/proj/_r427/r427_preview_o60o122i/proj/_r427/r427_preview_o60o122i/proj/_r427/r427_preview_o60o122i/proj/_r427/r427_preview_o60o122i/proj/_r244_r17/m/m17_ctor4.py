"""R244 m17: correct .text-side negative control (m15 bug: capstone prints small displacements
in DECIMAL, so '4' and '8' were dropped; only '12' happened to be hex-printed).
Census: object-base (non esp/ebp) vfptr-constant stores grouped by displacement, parse both
'0x..' and decimal. Then:
  Y1 positive control: owning displacements 0/4/8/12/1728 must all be > 0
  Y2 negative control: the 21 gap displacements must be absent
  Y3 per-class attribution: for each store, the stored vtable's COL gives (owner T, offset o);
     record (T,o). Compare this set against the 1214 realised (X,offset) pairs.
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

VT = {}
for c, vlist in VTS.items():
    for v in vlist: VT[v] = (COLS[c]['td'], dd(COLS[c]['mdisp']))
mdx = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); mdx.detail = False
lo, hi = lib.TEXT_VA0, lib.TEXT_VA0 + lib.TEXT[4]
rx = re.compile(r'^(?:dword ptr )?\[(e[a-z]{2})(?: \+ (0x[0-9a-f]+|\d+))?\]$')
STACK = {'esp', 'ebp'}
byd = collections.Counter(); stored_pos = set(); tot = 0; stores = 0; samp = collections.defaultdict(list)
va = lo
while va < hi:
    end = min(va + 0x10000, hi)
    o = lib.off_of(va)
    for a, sz, mn, ops in mdx.disasm_lite(lib.DATA[o:o + (end - va)], va):
        tot += 1
        if mn != 'mov': continue
        s = ops.replace(', ', ',').split(',')
        if len(s) != 2: continue
        try: imm = int(s[1].strip(), 16) if s[1].strip().startswith('0x') else -1
        except ValueError: continue
        if imm not in VT: continue
        m = rx.match(s[0].strip())
        if not m: continue
        if m.group(1) in STACK: continue
        d = int(m.group(2), 16) if (m.group(2) or '').startswith('0x') else int(m.group(2) or 0)
        stores += 1; byd[d] += 1; stored_pos.add(VT[imm])
        if len(samp[d]) < 2: samp[d].append((hex(a), s[0].strip(), hex(imm), nm(VT[imm][0]), VT[imm][1]))
    va = end
print('Y0 instrs %d ; object-base vfptr stores %d ; distinct displacements %d' % (tot, stores, len(byd)))
print('Y0b displacement census sorted by disp:')
for d in sorted(byd):
    print('    disp=%-6d 0x%-5x n=%-4d %s' % (d, d, byd[d], samp[d][:1]))
own = [0, 4, 8, 12, 1728]; gap = [36, 172, 176, 240, 248]
print('Y1 positive control: %s' % {d: byd.get(d, 0) for d in own})
print('Y2 negative control: %s' % {d: byd.get(d, 0) for d in gap})
ck('Y1 all owning displacements have object-base vfptr stores', all(byd.get(d, 0) > 0 for d in own),
   str({d: byd.get(d, 0) for d in own}))
ck('Y2 no object-base vfptr store at a gap displacement', all(byd.get(d, 0) == 0 for d in gap),
   str({d: byd.get(d, 0) for d in gap}))

realised = set()
for X in P:
    for e in CLP2.get(X, []): realised.add((X, dd(e['off'])))
print('Y3 distinct (owner,offset) positions stored by code = %d ; realised COL pairs = %d'
      % (len(stored_pos), len(realised)))
print('Y3b stored but not a COL pair: %d %s' % (len(stored_pos - realised),
      [(nm(t), o) for t, o in list(stored_pos - realised)[:5]]))
print('Y3c COL pairs never stored by code: %d / 1214' % len(realised - stored_pos))
ck('Y3 every stored vfptr position corresponds to a real COL pair', not (stored_pos - realised))
print('elapsed %.1fs' % (time.time()-t0))
print('\n%d assertions, %d FAIL' % (len(R), sum(1 for _, c2, _ in R if not c2)))
