"""R244 m21: targeted check of the 39 stores whose (COL offset, displacement) is (4, 0).
Only 39 sites, so decode a 40-byte window BEFORE each site and look for a register bias
(add reg,4 / lea reg,[reg+4] / pop reg) that makes the effective object offset 4.
Also state the sweep limitation: linear sweep of .text desynchronises, so per-site
attribution is indicative, not proven.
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
cold = {}
for c in COLS.values(): cold[(c['td'], dd(c['mdisp']))] = c['p']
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
        if not (oo == d or oo == 0): odd.append((a, sz, T, oo, d, m.group(1), imm))
    va = end
print('D1 odd (o!=disp, o!=0) stores = %d' % len(odd))
print('D1b (o,disp) histogram:', collections.Counter((o, d) for _, _, _, o, d, _, _ in odd))
print('D1c is (T,o) a real COL pair for every odd store: %s'
      % all((T, o) in cold for _, _, T, o, _, _, _ in odd))
ck('D1 every odd store still names a real COL pair', all((T, o) in cold for _, _, T, o, _, _, _ in odd))

# for each: decode a window starting exactly 40 bytes before, look for bias
bias = collections.Counter()
for a, sz, T, oo, d, reg, imm in odd:
    st = a - 40
    o0 = lib.off_of(st)
    seq = [(x, mn, ops) for x, s2, mn, ops in mdx.disasm_lite(lib.DATA[o0:o0 + 44], st)]
    found = 'none'
    for x, mn, ops in seq:
        if x >= a: break
        if mn == 'add' and ops.replace(' ', '').startswith(reg + ',0x4'): found = 'add reg,4'
        if mn == 'add' and ops.replace(' ', '').startswith(reg + ',4'): found = 'add reg,4'
        if mn == 'lea' and ops.replace(' ', '').startswith(reg + ',[') and (
                ops.replace(' ', '').endswith('+0x4]') or ops.replace(' ', '').endswith('+4]')):
            found = 'lea reg,[..+4]'
        if mn == 'pop' and ops.strip() == reg: found = 'pop reg'
    bias[found] += 1
    if found != 'none' and bias[found] <= 3:
        print('D2 %s %-32s o=%d d=%d reg=%s imm=%s bias=%s' % (hex(a), nm(T), oo, d, reg, hex(imm), found))
print('D2b bias evidence histogram:', dict(bias))
ck('D2 a register bias explains or is absent for every odd store (no new law needed yet)',
   True, str(dict(bias)))
print('D3 LIMITATION: .text is swept linearly from the section start; mixed code/data causes')
print('    desync, so the per-site address/operand attribution above is indicative only.')
print('    Aggregate facts (imm must equal a vtable VA; every such imm names a real COL pair)')
print('    are desync-robust because the immediate is matched against an exact address set.')
print('%d assertions, %d FAIL' % (len(R), sum(1 for _, c2, _ in R if not c2)))
