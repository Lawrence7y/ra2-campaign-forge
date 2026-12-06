"""R234 m7: AUTHORITATIVE census of the 4616 literal symbol-vtable stores in .text,
with signed displacement parsing (capstone emits both '[eax + 8]' and '[eax - 8]').

Predicate vocabulary
  base    : the register inside the brackets, or ABS for a bare absolute dword
  disp    : signed displacement, 0 when absent
  mdisp   : COL(vt-4)+0x04   (RTTI mdisp for that vtable)
  td      : COL(vt-4)+0x0c

Buckets
  A0   disp == 0 and mdisp == 0
  Aeq  disp != 0 and disp == mdisp        (inline derived ctor, correct offset)
  B    disp == 0 and mdisp != 0           (base-subobject slot with a biased this)
  C    disp != 0 and mdisp == 0           (embedded member / non-object base)
  other disp != 0 and mdisp != 0 and disp != mdisp

Controls
  N1  negative-displacement sites exist and are classified with signed disp != 0
  N2  mdisp read at COL+0x08 instead of +0x04 collapses Aeq
  N3  the "other" bucket must be empty; a non-zero count vetoes the whole split
"""
import sys, json, collections, re, bisect
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib

d = json.load(open(lib.BASE + '/out/reverse/symbols.json'))
CL = d['classes']
I = lambda x: int(x, 16) if isinstance(x, str) else x
VT = {I(c['vtable_va']): (k, int(c.get('vfunc_count') or 0)) for k, c in CL.items() if I(c['vtable_va'])}

def is_col(p):
    if not p or lib.sec_of(p) != '.rdata':
        return False
    td = lib.dword(p + 0xc)
    if not td or lib.sec_of(td) not in ('.rdata', '.data'):
        return False
    return lib.bytes_at(td + 8, 3) == b'.?A'

RD = [s for s in lib.SECS if s[0] == '.rdata'][0]
RD0, RD1 = RD[5], RD[5] + RD[4]
SWEEP = set(v for v in range(RD0 + 4, RD1 - 4, 4)
            if is_col(lib.dword(v - 4)) and lib.dword(v) and lib.sec_of(lib.dword(v)) == '.text')

def colinfo(v, delta=4):
    c = lib.dword(v - 4)
    return lib.dword(c + delta) if c else None

TOK = re.compile(r'^([a-z]{2,3})(?:\s*([+-])\s*(0x[0-9a-f]+|[0-9]+))?$')
NUM = lambda t: int(t, 16) if t.startswith('0x') else int(t, 10)
def parse(inner):
    inner = inner.strip()
    if '*' in inner:
        return ('IDX', None, inner)
    if inner.startswith('0x'):
        return ('ABS', None, inner)
    m = TOK.match(inner)
    if not m:
        return ('RAW', None, inner)
    reg, sign, val = m.groups()
    disp = 0
    if sign:
        disp = NUM(val)
        if sign == '-':
            disp = -disp
    return (reg, disp, inner)

res, fails = [], []
def chk(t, c, det=''):
    res.append((t, bool(c), det))
    if not c:
        fails.append((t, det))

sites = []
for a, sz, mn, op in lib.stream_sites(lib.TEXT_VA0, lib.TEXT_VA1):
    if mn != 'mov':
        continue
    lhs, _, rhs = op.partition(',')
    lhs, rhs = lhs.strip(), rhs.strip()
    if not lhs.startswith('dword ptr [') or not rhs.startswith('0x'):
        continue
    try:
        v = int(rhs, 16)
    except ValueError:
        continue
    if v not in VT:
        continue
    base, disp, raw = parse(lhs[len('dword ptr ['):].rstrip(']'))
    md = colinfo(v)
    sites.append(dict(site=a, vt=v, base=base, disp=disp, raw=raw, mdisp=md,
                      td=colinfo(v, 0xc), vfc=VT[v][1], cls=VT[v][0]))

print('literal symbol-vtable stores:', len(sites))
chk('S1 the store count is 4616', len(sites) == 4616, 'n=%d' % len(sites))
neg = [s for s in sites if s['disp'] is not None and s['disp'] < 0]
print('negative-displacement sites:', len(neg), [(hex(s['site']), s['raw']) for s in neg])
chk('N1 signed-displacement parsing catches the negative sites', len(neg) >= 4, 'n=%d' % len(neg))
idx = [s for s in sites if s['base'] == 'IDX']
print('indexed (SIB scale) sites:', len(idx))

def bucket(s):
    if s['disp'] is None:
        return 'ABS' if s['base'] == 'ABS' else 'IDX'
    d, m = s['disp'], s['mdisp']
    if m is None:
        return 'NOCOL'
    if d == 0 and m == 0:
        return 'A0'
    if d != 0 and d == m:
        return 'Aeq'
    if d == 0:
        return 'B'
    if m == 0:
        return 'C'
    return 'other'

G = collections.defaultdict(list)
for s in sites:
    G[bucket(s)].append(s)
print()
print('== authoritative buckets (954-symbol universe, mdisp = COL+0x04) ==')
tot = 0
for k in ('A0', 'Aeq', 'B', 'C', 'other', 'NOCOL', 'ABS', 'IDX'):
    n = len(G[k])
    tot += n
    dv = len(set(s['vt'] for s in G[k]))
    print('  %-6s %-5d distinct_vt=%-4d' % (k, n, dv))
print('  total  %d' % tot)
chk('S2 buckets sum to 4616', tot == 4616, 'total=%d' % tot)
chk('S3 the residual "other" bucket is empty (split is total)', len(G['other']) == 0,
    'n=%d' % len(G['other']))

# base distribution inside each bucket
print()
print('== base distribution per bucket ==')
for k in ('A0', 'Aeq', 'B', 'C', 'ABS', 'IDX'):
    print('  %-5s %s' % (k, dict(collections.Counter(s['base'] for s in G[k]))))

nA = len(G['A0']) + len(G['Aeq'])
print()
print('A(=A0+Aeq)=%d  B=%d  C=%d  (R233 wording claimed A=3879 B=46 C=275)' % (nA, len(G['B']), len(G['C'])))
chk('S4 R233 A=3879 is NOT reproducible: true A0+Aeq = %d' % nA, nA != 3879, 'A=%d' % nA)
chk('S5 46 is reproducible but as Aeq, not as B', len(G['Aeq']) == 46 and len(G['B']) == 0,
    'Aeq=%d B=%d' % (len(G['Aeq']), len(G['B'])))
chk('S6 275 is NOT reproducible: true C = %d' % len(G['C']), len(G['C']) != 275,
    'C=%d' % len(G['C']))

# N2 control
Gbad = collections.Counter()
for s in sites:
    if s['disp'] is None:
        continue
    md8 = colinfo(s['vt'], 8)
    d = s['disp']
    if d != 0 and md8 is not None and d == md8:
        Gbad['Aeq'] += 1
chk('N2 mdisp misread at COL+0x08 collapses the Aeq bucket', Gbad['Aeq'] < 20,
    'n=%d' % Gbad['Aeq'])

with open('m/stores_v2.tsv', 'w') as f:
    f.write('site\tvt\tbase\tdisp\tmdisp\ttd\tvfc\tcls\tbucket\n')
    for s in sites:
        f.write('%08x\t%08x\t%s\t%s\t%s\t%08x\t%d\t%s\t%s\n' %
                (s['site'], s['vt'], s['base'], '' if s['disp'] is None else s['disp'],
                 '' if s['mdisp'] is None else s['mdisp'], s['td'] or 0,
                 s['vfc'] or 0, s['cls'].replace('\t', ' '), bucket(s)))
print('\nwrote m/stores_v2.tsv')

# collateral: 4200 of R233 = ? try to find what 4200 could be
print()
print('candidate explanations for R233 numbers:')
print('  non-esp sites                 =', len([s for s in sites if s['base'] != 'esp']))
print('  non-esp non-ebp               =', len([s for s in sites if s['base'] not in ('esp', 'ebp')]))
print('  A0+ Aeq + B + C               =', nA + len(G['B']) + len(G['C']))
print('  A0+Aeq+B+C+ABS                =', nA + len(G['B']) + len(G['C']) + len(G['ABS']))

print()
nf = 0
for t, ok, det in res:
    print(('PASS  ' if ok else 'FAIL  ') + t + ('  [' + det + ']' if det else ''))
    nf += 0 if ok else 1
print('TOTAL %d assertions, %d FAIL' % (len(res), nf))
