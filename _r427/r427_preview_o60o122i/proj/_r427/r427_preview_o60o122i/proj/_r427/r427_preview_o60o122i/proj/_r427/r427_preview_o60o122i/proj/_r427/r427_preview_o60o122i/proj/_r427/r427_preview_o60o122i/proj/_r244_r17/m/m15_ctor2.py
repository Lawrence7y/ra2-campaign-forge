"""R244 m15: refined text-side vfptr-store census.
Fix of m14: (1) allow the 'dword ptr ' prefix on zero-displacement operands too;
(2) restrict to NON-stack base registers (eax/ebx/ecx/edx/esi/edi), because esp/ebp
displacements are stack slots, not object fields. Positive control = owning displacements.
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

VTSET = set()
for vlist in VTS.values(): VTSET |= set(vlist)
mdx = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); mdx.detail = False
lo, hi = lib.TEXT_VA0, lib.TEXT_VA0 + lib.TEXT[4]
STACK = {'esp', 'ebp'}
rx = re.compile(r'^(?:dword ptr )?\[(e[a-z]{2})(?: \+ (0x[0-9a-f]+))?\]$')
byd = collections.Counter(); byd_stack = collections.Counter()
samp = collections.defaultdict(list); tot = 0; hit = 0
off_by_disp = collections.Counter()
va = lo
while va < hi:
    end = min(va + 0x10000, hi)
    o = lib.off_of(va)
    for a, sz, mn, ops in mdx.disasm_lite(lib.DATA[o:o + (end - va)], va):
        tot += 1
        if mn != 'mov': continue
        s = ops.replace(', ', ',').split(',')
        if len(s) != 2: continue
        m = rx.match(s[0].strip())
        if not m: continue
        base = m.group(1); d = int(m.group(2), 16) if m.group(2) else 0
        if base in STACK:
            byd_stack[d] += 1; continue
        try: imm = int(s[1].strip(), 16)
        except ValueError: continue
        if imm not in VTSET: continue
        hit += 1; byd[d] += 1
        if len(samp[d]) < 3: samp[d].append((hex(a), s[0].strip(), hex(imm)))
    va = end
print('W1 instrs %d ; object-base vfptr stores %d' % (tot, hit))
print('W2 displacement census (top 18):')
for d, n in byd.most_common(18):
    print('    disp=0x%-5x %-6d %s' % (d, n, samp[d][:2]))
own = [0, 4, 8, 12, 1728]
gap = [36, 172, 176, 240, 248]
print('W3 positive control owning disps:', {d: byd.get(d, 0) for d in own})
print('W4 negative control gap disps  :', {d: byd.get(d, 0) for d in gap})
ck('W3 owning displacements all have vfptr stores', all(byd.get(d, 0) > 0 for d in own),
   str({d: byd.get(d, 0) for d in own}))
ck('W4 gap displacements have NO object-base vfptr store', all(byd.get(d, 0) == 0 for d in gap),
   str({d: byd.get(d, 0) for d in gap}))
print('W5 stack-base (esp/ebp) counts at gap disps, for contrast:',
      {d: byd_stack.get(d, 0) for d in gap})
print('elapsed %.1fs' % (time.time()-t0))
print('\n%d assertions, %d FAIL' % (len(R), sum(1 for _, c2, _ in R if not c2)))
