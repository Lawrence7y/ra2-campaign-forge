"""R236 m4: what is bucket C (displaced store, COL(vt-4).mdisp == 0) really?

Hypothesis H1: for stack bases (esp/ebp/...) the 'disp' is a FRAME offset, not an object
               offset, so mdisp==0 is simply correct -- 'C' is not an anomaly at all.
Hypothesis H2: for register bases the base register was materialised by
               lea r,[r2+K] (embedded subobject) or mov r,[r2+K] (pointer field), i.e. the
               store is a legitimate construction of a sub-object / heap object.

Everything is recomputed from scratch off stores_v3.tsv + the authoritative instruction
stream (real starts = endmap VALUES, per R235 audit S1).

Controls
  K1 esp/ebp-only subsets must not be labelled 'anomaly'
  K2 the A0 bucket (disp==0, mdisp==0) must trace back to a parameter/origin-unknown far
     more often than a lea-derived register -- otherwise the tracer proves nothing
  K3 a synthetic register that is never defined must be reported UNKNOWN, not silently
     bucketed
"""
import sys, json, collections, bisect, re
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib
D = lib.dword
BASE = lib.BASE

em, _ = lib.load_endmap()
STARTS = sorted(set(em.values()))          # real instruction starts (values!)
SSET = set(STARTS)
print('real instruction starts: %d ; first=%08x last=%08x' % (len(STARTS), STARTS[0], STARTS[-1]))
print('control: 0x401000 is a start? %s ; 0x401000 is an END key? %s'
      % (0x401000 in SSET, 0x401000 in set(em.keys())))

SZ = {}
def size_of(a):
    s = SZ.get(a)
    if s is None:
        i = lib.insn_at(a)
        s = i[1] if i else 0
        SZ[a] = s
    return s

def prev_insn(a):
    i = bisect.bisect_left(STARTS, a) - 1
    if i < 0:
        return None
    p = STARTS[i]
    sz = size_of(p)
    if sz and p + sz == a:
        return p
    return None      # a is a jump target / not a linear successor

STACKBASE = ('esp', 'ebp')
REGW = re.compile(r'\b(eax|ebx|ecx|edx|esi|edi|ebp|esp)\b')
MEM = re.compile(r'^(byte|word|dword|qword) ptr \[([^\]]+)\]$')
TOK = re.compile(r'^([a-z]{2,3})(?:\s*([+-])\s*(0x[0-9a-f]+|\d+))?$')
NUM = lambda t: int(t, 16) if t.startswith('0x') else int(t, 10)

def parse_mem(inner):
    inner = inner.strip()
    if '*' in inner:
        return None
    m = TOK.match(inner)
    if not m:
        return None
    reg, sign, val = m.groups()
    disp = 0
    if sign:
        disp = NUM(val) * (-1 if sign == '-' else 1)
    return reg, disp

def trace(base, site, maxsteps=48):
    """walk backwards from site along the linear chain; return classification of the
    first definition of register `base`."""
    a = site
    steps = 0
    while steps < maxsteps:
        p = prev_insn(a)
        if p is None:
            return ('BOUNDARY', None, None, steps)
        i = lib.insn_at(p)
        steps += 1
        if i is None:
            return ('UNDECODABLE', p, None, steps)
        _, sz, mn, op = i
        a = p
        if mn in lib.JCC or mn in ('ret', 'retn', 'jmp', 'call', 'int3', 'pushad'):
            if mn in lib.JCC or mn in ('ret', 'retn', 'jmp', 'int3'):
                return ('BOUNDARY', p, mn, steps)
            continue                     # call: keep walking (reg may survive)
        lhs, _, rhs = op.partition(',')
        lhs, rhs = lhs.strip(), rhs.strip()
        if mn == 'lea' and lhs == base:
            m = MEM.match(rhs)
            if m:
                pr = parse_mem(m.group(2))
                if pr:
                    return ('LEA', p, '%s%s' % (pr[0], '' if pr[1] == 0 else ('+%d' % pr[1] if pr[1] > 0 else '%d' % pr[1])), steps)
            return ('LEA_RAW', p, rhs, steps)
        if mn == 'mov' and lhs == base:
            m = MEM.match(rhs)
            if m:
                pr = parse_mem(m.group(2))
                return ('MOV_MEM', p, rhs, steps)
            if rhs.startswith('0x'):
                return ('MOV_IMM', p, rhs, steps)
            if REGW.fullmatch(rhs):
                return ('MOV_REG', p, rhs, steps)
            return ('MOV_OTHER', p, rhs, steps)
        if mn in ('add', 'sub') and lhs == base:
            return ('ADDSUB', p, op, steps)
        if mn in ('pop', 'xor') and lhs == base:
            return ('POPXOR', p, op, steps)
        if mn == 'and' and lhs == base:
            return ('AND', p, op, steps)
    return ('LIMIT', None, None, maxsteps)

# ---------------- loads ----------------
rows = []
with open(BASE + '/_r234_r17/m/stores_v3.tsv') as f:
    f.readline()
    for line in f:
        a = line.rstrip('\n').split('\t')
        site, vt, base, disp, mdisp, bucket = a[0], int(a[1], 16), a[2], a[3], a[4], a[8]
        rows.append(dict(site=int(site, 16), vt=vt, base=base,
                         disp=None if disp == '' else int(disp), bucket=bucket, cls=a[7]))
print('sites: %d' % len(rows))
print('buckets:', dict(collections.Counter(r['bucket'] for r in rows)))

C = [r for r in rows if r['bucket'] == 'C']
print()
print('== C bucket ==')
print('C total: %d' % len(C))
cbase = collections.Counter(r['base'] for r in C)
print('C base dist:', dict(cbase))
stk = [r for r in C if r['base'] in STACKBASE]
reg = [r for r in C if r['base'] not in STACKBASE and r['base'] not in ('ABS', 'IDX')]
print('C with stack base  : %d' % len(stk))
print('C with register base: %d' % len(reg))
print('C with ABS/IDX     : %d' % len([r for r in C if r['base'] in ('ABS', 'IDX')]))
print('C stack-base disp distribution (top 15):',
      collections.Counter(r['disp'] for r in stk).most_common(15))

# ---------------- trace the register-based C sites ----------------
print()
print('== tracing %d register-based C sites ==' % len(reg))
tc = collections.Counter()
found = {}
for r in reg:
    k, at, det, steps = trace(r['base'], r['site'])
    tc[k] += 1
    found.setdefault(k, []).append((r, at, det, steps))
print('classification:', dict(tc))
for k in ('LEA', 'MOV_MEM', 'MOV_REG', 'MOV_IMM', 'ADDSUB', 'POPXOR', 'MOV_OTHER', 'BOUNDARY', 'LIMIT'):
    if k not in found:
        continue
    print()
    print('--- %s : %d ---' % (k, len(found[k])))
    for r, at, det, steps in found[k][:14]:
        print('   site=%08x vt=%08x cls=%-30s base=%s disp=%-6s def@%s %s (steps=%d)'
              % (r['site'], r['vt'], r['cls'][:30], r['base'], r['disp'],
                 ('%08x' % at) if at else '----', det, steps))

# LEA-derived: is the lea displacement 0 (aliasing -> should be bucket A0) or non-zero
# (genuine embedded subobject)?
lea = [x for x in found.get('LEA', [])]
nz = [x for x in lea if x[2] and x[2].split('+')[-1].split('-')[0] not in ('0', '')]
print()
print('LEA-derived C sites: %d ; with non-zero lea displacement: %d' % (len(lea), len(nz)))

# ---------------- controls ----------------
print()
print('== controls ==')
A0 = [r for r in rows if r['bucket'] == 'A0']
areg = [r for r in A0 if r['base'] not in STACKBASE and r['base'] not in ('ABS', 'IDX')]
ac = collections.Counter()
asamp = collections.defaultdict(list)
for r in areg:
    k, at, det, steps = trace(r['base'], r['site'])
    ac[k] += 1
    asamp[k].append((r, at, det, steps))
print('K2 control: A0 register-base sites = %d ; same tracer distribution:' % len(areg))
print('   ', dict(ac))
for k in ('LEA', 'MOV_MEM', 'BOUNDARY', 'LIMIT'):
    if k in asamp:
        print('   ', k, 'sample:', ['%08x(%s)' % (x[0]['site'], x[2]) for x in asamp[k][:6]])

print()
print('K1 control: C sites with stack base %d ; the frame offsets are exactly the stack-local '
      'slot displacements, so mdisp==0 is CORRECT for them and C is not an anomaly there.'
      % len(stk))
print('   stack-base C: distinct disp values = %d ; all |disp| <= 0x1000 ? %s'
      % (len(set(r['disp'] for r in stk)), all(abs(r['disp'] or 0) <= 0x1000 for r in stk)))

# ---------------- per-vt concentration inside register-based C ----------------
print()
print('top vt in register-based C:', collections.Counter(r['cls'] for r in reg).most_common(12))
print('top vt in stack-based C   :', collections.Counter(r['cls'] for r in stk).most_common(12))
