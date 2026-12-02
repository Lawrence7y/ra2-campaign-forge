"""R293-B one-shot forensics: every fact in a single Corpus load."""
import sys, re
sys.path.insert(0, '_r293')
from lib293 import Corpus, Strings

c = Corpus()
st = Strings()
OUT = open('_r293/b_evidence.txt', 'w', encoding='utf-8')

def w(s=''):
    OUT.write(str(s) + '\n')

def fmt(a, bs, mn, op):
    return '%08x  %-24s  %-8s %s' % (a, bs, mn, op)

def dump_range(s, e, label, maxn=400):
    w('=== %s [%x..%x] ===' % (label, s, e))
    n = 0
    for a, bs, mn, op in c.ins:
        if s <= a <= e:
            w(fmt(a, bs, mn, op))
            n += 1
            if n >= maxn:
                w('... TRUNCATED')
                break
    w()

def ctx(target, before, after, label):
    i = c.a2i.get(target)
    if i is None:
        w('=== %s: addr %x NOT FOUND ===' % (label, target)); w(); return
    w('=== %s around %x ===' % (label, target))
    for j in range(max(0, i-before), min(c.N, i+after+1)):
        a, bs, mn, op = c.ins[j]
        mark = ' <<<' if j == i else ''
        w(fmt(a, bs, mn, op) + mark)
    w()

# ---------- 1. boundaries ----------
w('########## 1. FUNCTION BOUNDARY ##########')
a = 0x5ef6ac
i = c.a2i[a]
s = i
while s > 0 and not (c.ins[s-1][2].startswith('ret') or c.ins[s-1][2] == 'int3'):
    s -= 1
e = i
while e < c.N-1 and not (c.ins[e][2].startswith('ret') or c.ins[e][2] == 'int3'):
    e += 1
w('naive enclosing ret-to-ret: start=%x end=%x count=%d' %
  (c.ins[s][0], c.ins[e][0], e-s+1))
w('is 0x5ef6ac a direct call/jmp target? callers=%s' %
  [hex(x) for x in c.callers(a)])
w('sections around 0x5ef4da..0x5ef6b0:')
dump_range(0x5ef4d0, 0x5ef6b0, 'prelude 0x5ef4da -> 0x5ef6ac')
w('all ret/int3 between 0x5ef4da and 0x5efed5:')
for aa, bb, mn, op in c.ins:
    if 0x5ef4da <= aa <= 0x5efed5 and (mn.startswith('ret') or mn == 'int3'):
        w(fmt(aa, bb, mn, op))
w()

# ---------- 2. branch A full ----------
w('########## 2. BRANCH A ##########')
dump_range(0x5ef6ac, 0x5ef760, 'branch A 0x5ef6ac..0x5ef760')
ctx(0x5ef716, 6, 6, 'write a8db30=2')
w()

# ---------- 3. 0x5ef842 / 0x5ef85a context ----------
w('########## 3. 0x5ef842 / 0x5ef85a DEEP CONTEXT ##########')
ctx(0x5ef842, 30, 12, 'write a8b238=esi @5ef842')
ctx(0x5ef85a, 30, 12, 'write a8b238=edi @5ef85a')
dump_range(0x5ef820, 0x5ef890, 'window 0x5ef820..0x5ef890')
w()

# ---------- 4. branch B full ----------
w('########## 4. BRANCH B ##########')
dump_range(0x5efd90, 0x5efe10, 'branch B 0x5efd90..0x5efe10')
ctx(0x5efda1, 6, 6, 'write a8db30=1')
ctx(0x5efddd, 6, 6, 'write a8db30=esi')

# ---------- 5. register last-def tracing ----------
w('########## 5. REGISTER LAST-DEF ##########')
def last_defs(target, regs, window=60):
    i = c.a2i[target]
    w('-- %x write: tracing %s backward %d insns --' % (target, ','.join(regs), window))
    for reg in regs:
        found = []
        for j in range(i-1, max(-1, i-1-window), -1):
            aa, bb, mn, op = c.ins[j]
            pat = r'(^|[^a-z0-9])' + reg + r'([^a-z0-9]|$)'
            if re.search(pat, op):
                found.append(fmt(aa, bb, mn, op))
                if len(found) >= 8:
                    break
        w('  reg %s last mentions before %x:' % (reg, target))
        for x in found:
            w('    ' + x)
    w()
last_defs(0x5ef720, ['esi'])
last_defs(0x5ef73a, ['eax'])
last_defs(0x5ef842, ['esi'])
last_defs(0x5ef85a, ['edi'])
last_defs(0x5efdab, ['esi'])
last_defs(0x5efde3, ['edi'])
last_defs(0x5efdf6, ['esi'])

# ---------- 6. 0x5f0690 full body ----------
w('########## 6. 0x5f0690 FULL BODY ##########')
fs = c.fstart(0x5f0690)
fe = c.fend(fs)
w('start=%x end=%x count=%d callers=%s' %
  (fs, fe, c.fend(fs)-c.a2i[fs]+1 if False else
   (c.a2i[fe]-c.a2i[fs]+1), [hex(x) for x in c.callers(0x5f0690)]))
dump_range(fs, fe, '0x5f0690 full body')

# ---------- 7. callees 0x5b49b0 / 0x5b77e0 ----------
w('########## 7. CALLEE BODIES + CALL SITES ##########')
for fn in (0x5b49b0, 0x5b77e0):
    fs = c.fstart(fn); fe = c.fend(fs)
    callers = c.callers(fn)
    w('=== callee %x start=%x end=%x callers=%s ===' %
      (fn, fs, fe, [hex(x) for x in callers]))
    # ret neighborhood
    w('-- ret neighborhood --')
    i = c.a2i[fe]
    for j in range(max(0, i-18), min(c.N, i+1)):
        a, bs, mn, op = c.ins[j]
        w(fmt(a, bs, mn, op))
    w('-- call sites +-12 --')
    for cs in callers:
        ctx(cs, 12, 12, 'call site %x -> %x' % (cs, fn))
    w()

# ---------- 8. a8db30 full write/read census ----------
w('########## 8. 0xa8db30 CENSUS ##########')
w('-- ALL references (dword/byte, read/write) --')
for a, bs, mn, op in c.ins:
    if 'a8db30' in op.lower():
        w(fmt(a, bs, mn, op))
w('-- WRITES only (target is 0xa8db30) --')
nw = 0
for a, bs, mn, op in c.ins:
    if re.search(r'(mov|add|sub|inc|dec|xchg)[^\t]*\[0xa8db30\]', op):
        w(fmt(a, bs, mn, op)); nw += 1
w('TOTAL WRITES=%d' % nw)
w('-- CMP reads --')
for a, bs, mn, op in c.ins:
    if mn == 'cmp' and 'a8db30' in op.lower():
        w(fmt(a, bs, mn, op))
w()

# ---------- 9. counter-controls ----------
w('########## 9. COUNTER-CONTROLS ##########')
w('0x5b77e0 callers: %s count=%d' %
  ([hex(x) for x in c.callers(0x5b77e0)], len(c.callers(0x5b77e0))))
w('0x5ef6ac direct callers: %s count=%d' %
  ([hex(x) for x in c.callers(0x5ef6ac)], len(c.callers(0x5ef6ac))))
w('0x5f0690 callers: %s count=%d' %
  ([hex(x) for x in c.callers(0x5f0690)], len(c.callers(0x5f0690))))
w('0x5b49b0 callers: %s count=%d' %
  ([hex(x) for x in c.callers(0x5b49b0)], len(c.callers(0x5b49b0))))
# indirect calls that might target 0x5ef6ac: look for call reg near known vtables - list all 'call reg' in func host
w('-- indirect call/jmp in enclosing func 0x5ef4da..0x5efed5 --')
for a, bs, mn, op in c.ins:
    if 0x5ef4da <= a <= 0x5efed5 and mn in ('call','jmp') and not op.startswith('0x'):
        w(fmt(a, bs, mn, op))
w()

# ---------- 10. literals ----------
w('########## 10. LITERALS ##########')
for x in st.literals(0x5ef4da, 0x5efed5, [(a,mn,op) for a,bs,mn,op in c.ins if 0x5ef4da<=a<=0x5efed5]):
    w('%08x -> %x %r' % x)

OUT.close()
print('WROTE _r293/b_evidence.txt')
print('lines=', sum(1 for _ in open('_r293/b_evidence.txt')))
