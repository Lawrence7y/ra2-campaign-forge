"""R234 m8: hunt the provenance of R233's A=3879 / B=46 / C=275 triple.
Correct parse (decimal + hex displacements, signed).  Both universes.
Also reproduces 275 exactly by reintroducing the negative-displacement bug.
"""
import sys, json, collections, re, itertools
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib

d = json.load(open(lib.BASE + '/out/reverse/symbols.json'))
I = lambda x: int(x, 16) if isinstance(x, str) else x
VT = {I(c['vtable_va']): (k, int(c.get('vfunc_count') or 0)) for k, c in d['classes'].items() if I(c['vtable_va'])}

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

def mdo(v, delta=4):
    c = lib.dword(v - 4)
    return lib.dword(c + delta) if c else None

TOK = re.compile(r'^([a-z]{2,3})(?:\s*([+-])\s*(0x[0-9a-f]+|[0-9]+))?$')
NUM = lambda t: int(t, 16) if t.startswith('0x') else int(t, 10)

def parse_correct(inner):
    inner = inner.strip()
    if inner.startswith('0x'):
        return 'ABS', None
    m = TOK.match(inner)
    if not m:
        return inner, 0          # e.g. 'eax - 8' when using a +/- naive splitter
    reg, sign, val = m.groups()
    if not sign:
        return reg, 0
    v = NUM(val)
    return reg, (-v if sign == '-' else v)

def parse_buggy(inner):
    """R233-style: split on '+', int(dp,16); no sign handling, no decimal awareness."""
    if inner.startswith('0x'):
        return 'ABS', None
    if '+' in inner:
        b, dp = inner.split('+')
        try:
            return b.strip(), int(dp.strip(), 16)
        except ValueError:
            return b.strip(), 0
    return inner.strip(), 0

def collect(parser, sym_only):
    out = []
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
        if v not in SWEEP or (sym_only and v not in VT):
            continue
        base, disp = parser(lhs[len('dword ptr ['):].rstrip(']'))
        out.append((a, v, base, disp, mdo(v)))
    return out

def grid(rows):
    g = collections.Counter()
    for a, v, base, disp, md in rows:
        if disp is None:
            g['ABS'] += 1
            continue
        if disp == 0 and md == 0:
            g['A0'] += 1
        elif disp != 0 and disp == md:
            g['Aeq'] += 1
        elif disp == 0:
            g['B'] += 1
        elif md == 0:
            g['C'] += 1
        else:
            g['O'] += 1
        g[('base', base)] += 1
    return g

for name, parser in (('correct', parse_correct), ('buggy', parse_buggy)):
    for sym in (True, False):
        rows = collect(parser, sym)
        g = grid(rows)
        A = g['A0'] + g['Aeq']
        print('parse=%-7s universe=%-9s sites=%-5d A=%-5d(A0=%d,Aeq=%d) B=%-3d C=%-5d O=%d ABS=%d'
              % (name, '954' if sym else '1214', len(rows), A, g['A0'], g['Aeq'], g['B'], g['C'], g['O'], g['ABS']))
    print()

print('== can 3879 be reached? universe totals ==')
for name, parser in (('correct', parse_correct), ('buggy', parse_buggy)):
    for sym in (True, False):
        rows = collect(parser, sym)
        g = grid(rows)
        ne = [1 for a, v, base, disp, md in rows if base not in ('esp', 'ebp') and disp is not None]
        print('  parse=%-7s %-5s non-esp-reg=%-5d  A0+Aeq+C+ABS=%d  A0+Aeq+B+C=%d'
              % (name, '954' if sym else '1214', len(ne), g['A0'] + g['Aeq'] + g['C'] + g['ABS'],
                 g['A0'] + g['Aeq'] + g['B'] + g['C']))

print()
print('== the 5 negative-displacement sites that explain 275 vs 280 ==')
rows = collect(parse_correct, True)
neg = [(a, v, base, disp, md) for a, v, base, disp, md in rows
       if disp is not None and disp < 0]
for a, v, base, disp, md in neg:
    print('  %08x vt=%08x base=%-4s disp=%-4d mdisp=%d  %s' %
          (a, v, base, disp, md, lib.fmt(lib.insn_at(a))))
print('  count=%d ; C(non-stack, correct)=%d ; C minus these = %d'
      % (len(neg), len([1 for a, v, b2, dp, m2 in rows if dp not in (None, 0) and m2 == 0 and b2 not in ('esp', 'ebp')]),
         len([1 for a, v, b2, dp, m2 in rows if dp not in (None, 0) and m2 == 0 and b2 not in ('esp', 'ebp')]) - len(neg)))
