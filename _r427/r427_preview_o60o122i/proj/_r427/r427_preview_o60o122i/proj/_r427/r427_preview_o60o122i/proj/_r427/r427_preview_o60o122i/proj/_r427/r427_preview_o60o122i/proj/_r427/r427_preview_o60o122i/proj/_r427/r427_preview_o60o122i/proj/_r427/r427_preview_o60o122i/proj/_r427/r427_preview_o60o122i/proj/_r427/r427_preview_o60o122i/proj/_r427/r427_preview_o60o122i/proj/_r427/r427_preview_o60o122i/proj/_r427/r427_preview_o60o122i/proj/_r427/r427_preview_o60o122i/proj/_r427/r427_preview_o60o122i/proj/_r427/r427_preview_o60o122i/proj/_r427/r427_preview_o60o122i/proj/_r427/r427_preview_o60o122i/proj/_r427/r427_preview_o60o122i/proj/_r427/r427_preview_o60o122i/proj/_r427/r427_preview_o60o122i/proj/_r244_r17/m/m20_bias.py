"""R244 m20: characterise the 39 remaining stores (o==4, disp==0). Are they all one uniform
pattern? If yes, they are a register-biased store (the register holds this+delta), not a law
violation. Verify uniformity and look for a nearby `lea reg,[reg-...]` / `add reg,-4`.
"""
import sys, re, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib, capstone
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
odd = []
va = lo
while va < hi:
    end = min(va + 0x10000, hi)
    o0 = lib.off_of(va)
    for a, sz, mn, ops in mdx.disasm_lite(lib.DATA[o0:o0 + (end - va)], va):
        if mn != 'mov': continue
        s = ops.replace(', ', ',').split(',')
        if len(s) != 2: continue
        t = s[1].strip()
        if not t.startswith('0x'): continue
        try: imm = int(t, 16)
        except ValueError: continue
        if imm not in VT: continue
        m = rx.match(s[0].strip())
        if not m or m.group(1) in STACK: continue
        d = int(m.group(2), 16) if (m.group(2) or '').startswith('0x') else int(m.group(2) or 0)
        T, oo = VT[imm]
        if not (oo == d or (oo == 0)): odd.append((a, T, oo, d, m.group(1)))
    va = end
print('C1 odd stores = %d' % len(odd))
print('C1b (COL offset, store displacement) histogram:', collections.Counter((o, d) for _, _, o, d, _ in odd))
print('C1c base registers:', collections.Counter(r for *_, r in odd))
# context: 4 instructions before each
for a, T, oo, d, reg in odd[:6]:
    o = lib.off_of(a - 20); buf = lib.DATA[o:o + 24]
    ctx = [(hex(x), mn2, ops2) for x, sz, mn2, ops2 in mdx.disasm_lite(buf, a - 20)][:6]
    print('C2 %s  %-34s o=%d d=%d reg=%s' % (hex(a), nm(T), oo, d, reg))
    for c2 in ctx: print('      ', c2)
ck('C1 all odd stores are one uniform (o=4,d=0) pattern', set((o, d) for _, _, o, d, _ in odd) == {(4, 0)},
   str(collections.Counter((o, d) for _, _, o, d, _ in odd)))
print('%d assertions, %d FAIL' % (len(R), sum(1 for _, c2, _ in R if not c2)))
