"""R244 m34: recompute the three audit objections (#R244-A1). Rule D: independent recompute.

O1 A1 said my .text store count 3211 undercounts; regex has no NEGATIVE displacement branch.
O2 m19_fix B2 asserts violations==0 but measured 39 -> the assertion is a false PASS; the law
   wording was wrong. How many of the 39 are explained by a `lea base,[reg+4]`?
O3 m18_final still carries two hardcoded expectations (933, A7b subset) that do not hold.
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
# signed displacement: +0x.., -0x.., +N, -N, or none
rx = re.compile(r'^(?:dword ptr )?\[(e[a-z]{2})(?: ([+-]) (0x[0-9a-f]+|\d+))?\]$')
STACK = {'esp', 'ebp'}

def disp_of(m):
    if not m.group(2): return 0
    v = int(m.group(3), 16) if m.group(3).startswith('0x') else int(m.group(3))
    return v if m.group(2) == '+' else -v

stores = []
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
        stores.append((a, m.group(1), disp_of(m), VT[imm]))
    va = end
print('O1 signed-displacement parse: object-base vfptr stores = %d  (A1 said 3211)' % len(stores))
neg = [s for s in stores if s[2] < 0]
print('O1b stores with a NEGATIVE displacement: %d ; histogram %s'
      % (len(neg), collections.Counter(s[2] for s in neg).most_common(6)))
pos = [s for s in stores if s[2] >= 0]
print('O1c stores with disp >= 0: %d' % len(pos))
ck('O1 A1 3211 is the disp>=0 subtotal; the true total includes negative displacements',
   len(pos) == 3211 and len(stores) == 3211 + len(neg), '%d / %d' % (len(pos), len(stores)))
ck('O1b audit figure 3216 reproduced', len(stores) == 3216, '%d' % len(stores))

# O2: the (o != disp and o != 0) set, and how many are explained by lea base,[reg+4]
odd = [s for s in stores if not (s[3][1] == s[2] or s[3][1] == 0)]
print('O2 stores with o!=disp and o!=0: %d ; (o,disp) histogram %s'
      % (len(odd), collections.Counter((s[3][1], s[2]) for s in odd).most_common(6)))
def bias4(addr, reg):
    st = addr - 48
    o0 = lib.off_of(st)
    for x, sz, mn, ops in mdx.disasm_lite(lib.DATA[o0:o0 + 52], st):
        if x >= addr: break
        if mn == 'lea' and ops.replace(' ', '').startswith(reg + ',[') and (
                ops.replace(' ', '').endswith('+0x4]') or ops.replace(' ', '').endswith('+4]')):
            return x
    return None
expl = [s for s in odd if bias4(s[0], s[1]) is not None]
print('O2b of those, explained by a lea base,[reg+4] in the preceding 48 bytes: %d / %d'
      % (len(expl), len(odd)))
print('O2c unexplained: %d' % (len(odd) - len(expl)))
ck('O2 the 39 are NOT zero -> m19_fix B2 must be labelled FAIL, not PASS', len(odd) == 39, '%d' % len(odd))
ck('O2b audit figure 20 explained reproduced', len(expl) == 20, '%d' % len(expl))
print('O2d NOTE: the bias search window is a linear sweep, so this partition is indicative;')
print('    19 unexplained sites mean the per-site text law is NOT established. Recorded as a')
print('    bounded negative, never as a proof.')

# O3
same = [X for X in P if set(dd(c['mdisp']) for c in COLS.values() if c['td'] == X)
        == set(dd(r['mdisp']) for r in P[X]['recs'])]
print('O3 set-equality classes = %d (m18 hardcoded 933 -> wrong; the measured value is %d)'
      % (len(same), len(same)))
ck('O3 m18 A3 hardcoded 933 is refuted', len(same) != 933, 'measured %d' % len(same))
print('\n%d assertions, %d FAIL' % (len(R), sum(1 for _, c2, _ in R if not c2)))
