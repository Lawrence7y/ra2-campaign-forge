"""R244 m35: sensitivity of the 'lea base,[reg+4]' explanation to the lookback window.
The audit (#R244-A1) reports 20/39, I measured 12/39 with a 48-byte window. Neither is a
law: a linear sweep desynchronises. Report the whole curve instead of one number.
"""
import sys, re, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib, capstone
VT = {}
for c, vlist in VTS.items():
    for v in vlist: VT[v] = (COLS[c]['td'], dd(COLS[c]['mdisp']))
mdx = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); mdx.detail = False
lo, hi = lib.TEXT_VA0, lib.TEXT_VA0 + lib.TEXT[4]
rx = re.compile(r'^(?:dword ptr )?\[(e[a-z]{2})(?: ([+-]) (0x[0-9a-f]+|\d+))?\]$')
STACK = {'esp', 'ebp'}
def dsp(m):
    if not m.group(2): return 0
    v = int(m.group(3), 16) if m.group(3).startswith('0x') else int(m.group(3))
    return v if m.group(2) == '+' else -v
odd = []
va = lo
while va < hi:
    end = min(va + 0x10000, hi); o0 = lib.off_of(va)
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
        d = dsp(m); o = VT[imm][1]
        if not (o == d or o == 0): odd.append((a, m.group(1), d, o))
    va = end
print('odd = %d (all (o,disp)==(4,0): %s)' % (len(odd), set((x[3], x[2]) for x in odd) == {(4, 0)}))
for W in (16, 32, 48, 64, 96, 128):
    n = 0
    for a, reg, d, o in odd:
        st = a - W; o0 = lib.off_of(st)
        hit = False
        for x, sz, mn, ops in mdx.disasm_lite(lib.DATA[o0:o0 + W + 8], st):
            if x >= a: break
            z = ops.replace(' ', '')
            if mn == 'lea' and z.startswith(reg + ',[') and (z.endswith('+0x4]') or z.endswith('+4]')):
                hit = True; break
        n += hit
    print('  lookback %3d bytes -> %2d / %d explained (%.0f%%)' % (W, n, len(odd), 100.0*n/len(odd)))
print('NOTE: the curve is not flat, so the explanation count is an artifact of the window,')
print('      not a law. Recorded as: 39 sites, 12..20 explicable depending on window, >=19')
print('      never explicable -> per-site text attribution NOT established.')
