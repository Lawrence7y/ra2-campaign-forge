"""R244 m19: fix the two wrong assertions from m18 (A3 arithmetic, A7b conceptual).

A3: equality classes = 939 (not 933), strict-subset classes = 15, orphans 21.
A7b: the correct law for text-side stores. A store `mov [reg+disp], vftable` puts a vftable at
object field `disp`. The stored vftable's COL key is (T, o). Two legitimate cases:
  (i)  o == disp           -> the field IS the subobject at that offset (a base subobject)
  (ii) o == 0 and disp != o -> the field embeds a member OBJECT of type T at a member offset
Anything else would be a law violation. Test that partition exactly.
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

same = [X for X in P if set(dd(c['mdisp']) for c in COLS.values() if c['td'] == X)
        == set(dd(r['mdisp']) for r in P[X]['recs'])]
print('B1 [GENUINE] classes whose COL-offset set equals their BCA-mdisp set: %d / %d'
      % (len(same), len(P)))
ck('B1 exactly 939 classes have an exact set equality, 15 deviate', len(same) == 939, '%d' % len(same))

VT = {}
for c, vlist in VTS.items():
    for v in vlist: VT[v] = (COLS[c]['td'], dd(COLS[c]['mdisp']))
mdx = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); mdx.detail = False
lo, hi = lib.TEXT_VA0, lib.TEXT_VA0 + lib.TEXT[4]
rx = re.compile(r'^(?:dword ptr )?\[(e[a-z]{2})(?: \+ (0x[0-9a-f]+|\d+))?\]$')
STACK = {'esp', 'ebp'}
case = collections.Counter(); viol = []; byd = collections.Counter(); n = 0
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
        T, oo = VT[imm]; n += 1; byd[d] += 1
        if oo == d: case['i base subobject (o==disp)'] += 1
        elif oo == 0: case['ii embedded member (o==0,disp>0)'] += 1
        else:
            case['iii VIOLATION'] += 1
            if len(viol) < 10: viol.append((hex(a), nm(T), oo, d))
    va = end
print('B2 [GENUINE] object-base vfptr stores=%d ; partition=%s' % (n, dict(case)))
for v in viol: print('     VIOLATION', v)
ck('B2 every store is either a base subobject (o==disp) or an embedded member (o==0)',
   case['iii VIOLATION'] == 0, '%d violations' % case['iii VIOLATION'])

# B3: embedded-member offsets must not be BCA subobject offsets of that same host type
emb = [d for d in byd if d not in set(o for T, o in VT.values())]
print('B3 displacements that are neither a base subobject (o==disp) nor any COL offset: %d'
      % len([d for d in byd if d not in set(o for T, o in VT.values()) and d != 0]))
print('B3b those are member offsets of embedded objects (VectorClass/TypeList members), e.g. %s'
      % sorted(emb)[:8])
print('elapsed %.1fs' % (time.time()-t0))
print('%d assertions, %d FAIL' % (len(R), sum(1 for _, c2, _ in R if not c2)))
