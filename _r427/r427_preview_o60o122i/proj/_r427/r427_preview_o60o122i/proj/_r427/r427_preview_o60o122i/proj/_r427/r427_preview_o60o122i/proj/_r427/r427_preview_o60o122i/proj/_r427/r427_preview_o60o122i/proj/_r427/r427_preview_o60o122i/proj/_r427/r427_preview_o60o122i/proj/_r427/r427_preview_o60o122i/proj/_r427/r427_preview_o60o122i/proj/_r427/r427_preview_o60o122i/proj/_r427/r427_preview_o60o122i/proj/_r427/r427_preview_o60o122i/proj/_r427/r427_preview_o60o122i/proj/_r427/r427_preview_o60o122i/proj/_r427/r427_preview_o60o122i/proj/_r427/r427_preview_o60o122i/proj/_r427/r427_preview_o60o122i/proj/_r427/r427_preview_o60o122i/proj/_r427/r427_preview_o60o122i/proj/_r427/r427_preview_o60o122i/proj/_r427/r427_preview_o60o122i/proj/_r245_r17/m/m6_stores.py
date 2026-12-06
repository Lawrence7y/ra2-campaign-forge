"""R245 m6: build the .text object-store table ONCE and cache it.
Streams the whole .text with disasm_lite in <=64KB blocks (no detail, no whole-segment disasm),
finds `mov [reg+/-disp], imm32` where imm32 is a known vftable VA, and writes
  (site_va, base_reg, disp, class_td, col_offset)  ->  stores.json
Hard OOM rule: detail=False, block<=64KB, results released per block.
"""
import sys, re, json, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib, capstone
VT = {}
for c, vlist in VTS.items():
    for v in vlist: VT[v] = (COLS[c]['td'], dd(COLS[c]['mdisp']))
print('known vftable VAs: %d ; distinct COLs: %d ; entity vtables: %d'
      % (len(VT), len(VTS), sum(len(v) for v in VTS.values())))
mdx = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); mdx.detail = False
lo, hi = lib.TEXT_VA0, lib.TEXT_VA0 + lib.TEXT[4]
rx = re.compile(r'^(?:dword ptr )?\[(e[a-z]{2})(?: ([+-]) (0x[0-9a-f]+|\d+))?\]$')
STACK = {'esp', 'ebp'}
def disp_of(m):
    if not m.group(2): return 0
    v = int(m.group(3), 16) if m.group(3).startswith('0x') else int(m.group(3))
    return v if m.group(2) == '+' else -v
stores = []
va = lo; ninst = 0
while va < hi:
    end = min(va + 0x10000, hi); o0 = lib.off_of(va)
    chunk = lib.DATA[o0:o0 + (end - va)]
    for a, sz, mn, ops in mdx.disasm_lite(chunk, va):
        ninst += 1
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
        td, off = VT[imm]
        stores.append((a, m.group(1), disp_of(m), td, off))
    del chunk
    va = end
print('instructions %d ; vfptr stores %d' % (ninst, len(stores)))
print('neg-disp stores %d ; hist %s' % (sum(1 for s in stores if s[2] < 0),
      collections.Counter(s[2] for s in stores if s[2] < 0).most_common(5)))
json.dump(dict(ninst=ninst, stores=stores), open('/home/t628/projects/ra2-campaign-forge/_r245_r17/m/stores.json','w'))
print('cached -> _r245_r17/m/stores.json')
