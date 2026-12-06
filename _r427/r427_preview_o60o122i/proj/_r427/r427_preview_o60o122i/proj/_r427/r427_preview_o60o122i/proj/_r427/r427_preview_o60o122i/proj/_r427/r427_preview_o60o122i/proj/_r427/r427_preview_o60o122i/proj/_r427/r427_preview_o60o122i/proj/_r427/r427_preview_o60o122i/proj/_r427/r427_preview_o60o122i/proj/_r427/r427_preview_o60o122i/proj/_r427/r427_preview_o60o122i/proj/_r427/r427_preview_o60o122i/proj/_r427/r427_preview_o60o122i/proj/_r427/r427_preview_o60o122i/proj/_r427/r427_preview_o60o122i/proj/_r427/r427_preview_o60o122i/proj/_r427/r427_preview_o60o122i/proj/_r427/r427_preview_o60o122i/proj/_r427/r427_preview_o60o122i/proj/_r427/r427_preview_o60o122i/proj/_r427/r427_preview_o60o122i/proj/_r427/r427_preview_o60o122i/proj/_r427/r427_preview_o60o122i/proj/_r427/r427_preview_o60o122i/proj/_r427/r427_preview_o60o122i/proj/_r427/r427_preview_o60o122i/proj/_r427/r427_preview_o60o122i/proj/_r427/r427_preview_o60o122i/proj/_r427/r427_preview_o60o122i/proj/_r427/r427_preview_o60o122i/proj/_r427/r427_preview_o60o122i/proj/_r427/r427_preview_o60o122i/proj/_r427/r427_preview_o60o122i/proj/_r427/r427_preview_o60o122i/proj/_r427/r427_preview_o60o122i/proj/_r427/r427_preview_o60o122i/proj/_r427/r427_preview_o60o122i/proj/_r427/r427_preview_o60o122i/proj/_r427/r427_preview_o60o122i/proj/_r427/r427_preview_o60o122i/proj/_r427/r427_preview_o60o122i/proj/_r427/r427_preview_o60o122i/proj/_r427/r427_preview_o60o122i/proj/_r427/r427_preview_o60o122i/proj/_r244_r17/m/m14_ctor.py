"""R244 m14: NON-CIRCULAR confirmation that no vfptr exists at the 21 gap offsets.
Independent of RTTI: constructor code stores the vfptr with `mov dword ptr [reg+disp], imm32`
where imm32 is a vftable VA (i.e. imm32-4 is a CompleteObjectLocator). Stream .text with
md.disasm_lite (no detail) in 64KB chunks and census these stores by displacement.

Positive control: offsets that DO own a vftable (0, 4, 8, 12, 1728) must be present.
Negative control: the 21 gap displacements (36, 172, 176, 240, 248) must be absent.
"""
import sys, re, time, collections, bisect
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib, capstone
t0 = time.time()
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, '|', e)

VTSET = set()
for vlist in VTS.values(): VTSET |= set(vlist)
COLSET = set(COLS)
print('V1 vtables %d ; COL addresses %d' % (len(VTSET), len(COLSET)))

mdx = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); mdx.detail = False
lo, hi = lib.TEXT_VA0, lib.TEXT_VA0 + lib.TEXT[4]
pat = re.compile(r'^(?:dword ptr )?\[(e[a-z]{2}) \+ (0x[0-9a-f]+)\]$')
pat0 = re.compile(r'^\[(e[a-z]{2})\]$')
byd = collections.Counter(); byd_all = collections.Counter()
tot = 0; hits = 0; samples = collections.defaultdict(list)
CH = 0x10000
va = lo
while va < hi:
    end = min(va + CH, hi)
    off = lib.off_of(va)
    buf = lib.DATA[off:off + (end - va)]
    for a, sz, mn, ops in mdx.disasm_lite(buf, va):
        tot += 1
        if mn != 'mov': continue
        s = ops.replace(', ', ',').split(',')
        if len(s) != 2: continue
        dst, src = s[0].strip(), s[1].strip()
        if not src.startswith('0x'): continue
        try: imm = int(src, 16)
        except ValueError: continue
        m = pat.match(dst) or None
        if m: d = int(m.group(2), 16)
        elif pat0.match(dst): d = 0
        else: continue
        byd_all[d] += 1
        if imm in VTSET:
            hits += 1
            byd[d] += 1
            if len(samples[d]) < 3: samples[d].append((hex(a), dst, hex(imm)))
    va = end
print('V2 instructions scanned %d ; vfptr stores (imm == a vftable VA) %d ; all dword stores %d'
      % (tot, hits, sum(byd_all.values())))
print('V3 vfptr-store displacement census (top 20):')
for d, n in byd.most_common(20):
    print('    disp=%-6d (0x%-5x) n=%-4d %s' % (d, d, n, samples[d][:2]))

gap_disps = sorted(set([36, 172, 176, 240, 248]))
ctrl_disps = sorted(set([0, 4, 8, 12, 1728]))
print('V4 negative control (gap displacements) store counts:',
      {d: byd.get(d, 0) for d in gap_disps})
print('V5 positive control (owning displacements) store counts:',
      {d: byd.get(d, 0) for d in ctrl_disps})
ck('V5 vfptr stores exist at owning displacements (0/4/8/12/1728)',
   all(byd.get(d, 0) > 0 for d in ctrl_disps), str({d: byd.get(d, 0) for d in ctrl_disps}))
ck('V4 no vfptr store at any gap displacement', all(byd.get(d, 0) == 0 for d in gap_disps),
   str({d: byd.get(d, 0) for d in gap_disps}))
# V6 what if we accepted ANY dword store (control that the census is not empty-handed)
print('V6 any-dword-store counts at gap disps:', {d: byd_all.get(d, 0) for d in gap_disps})
print('elapsed %.1fs' % (time.time() - t0))
print('\n%d assertions, %d FAIL' % (len(R), sum(1 for _, c2, _ in R if not c2)))
