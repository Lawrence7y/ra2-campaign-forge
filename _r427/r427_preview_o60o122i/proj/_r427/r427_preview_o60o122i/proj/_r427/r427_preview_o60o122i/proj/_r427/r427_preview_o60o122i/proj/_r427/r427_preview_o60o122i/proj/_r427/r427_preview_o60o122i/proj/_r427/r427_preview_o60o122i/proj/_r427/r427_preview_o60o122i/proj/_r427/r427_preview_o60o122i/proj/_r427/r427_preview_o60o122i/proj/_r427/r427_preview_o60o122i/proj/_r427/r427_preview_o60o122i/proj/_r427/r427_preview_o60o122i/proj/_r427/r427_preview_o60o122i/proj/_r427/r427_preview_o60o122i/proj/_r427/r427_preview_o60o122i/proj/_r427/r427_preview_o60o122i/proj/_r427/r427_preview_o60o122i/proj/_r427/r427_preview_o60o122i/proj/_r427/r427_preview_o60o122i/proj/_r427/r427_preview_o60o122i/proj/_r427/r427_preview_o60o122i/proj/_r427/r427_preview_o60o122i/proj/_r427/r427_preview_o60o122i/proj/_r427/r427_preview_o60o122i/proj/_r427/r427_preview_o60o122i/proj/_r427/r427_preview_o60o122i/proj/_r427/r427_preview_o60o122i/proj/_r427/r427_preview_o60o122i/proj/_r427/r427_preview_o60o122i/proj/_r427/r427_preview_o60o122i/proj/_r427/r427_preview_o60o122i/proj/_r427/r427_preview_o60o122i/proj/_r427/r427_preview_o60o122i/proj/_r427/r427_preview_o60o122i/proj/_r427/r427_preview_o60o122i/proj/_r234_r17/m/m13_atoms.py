"""R234 m13: mechanical provenance search for R233's triple (A=3879, B=46, C=275, 4200).

Method: partition the 4616 literal symbol-vtable stores into ATOMIC cells over three
independent axes
    base      in {esp, ebp, reg, abs}
    disp      in {zero, nonzero, none}
    mdisp     in {zero, nonzero}
then enumerate ALL subsets of non-empty cells (<=2^k, k small) and report every subset
whose size equals one of the targets.  Run twice (correct / R233-style parser) and for
both universes (954 symbols / 1214 truth sweep).

Two parsers
  correct : capstone text with decimal-or-hex magnitude and sign  (validated against
            capstone detail.disp on every displaced site)
  naive   : split on '+' and int(part, 16)   (this is what a hex-only splitter does)
"""
import sys, json, collections, itertools
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib

d = json.load(open(lib.BASE + '/out/reverse/symbols.json'))
I = lambda x: int(x, 16) if isinstance(x, str) else x
CLS = {}
for k, c in d['classes'].items():
    v = I(c.get('vtable_va'))
    if v:
        CLS[v] = (k, int(c.get('vfunc_count') or 0))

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

def mdo(v, dl=4):
    c = lib.dword(v - 4)
    return lib.dword(c + dl) if c else None

raw = []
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
    if v not in SWEEP:
        continue
    raw.append((a, v, lhs[len('dword ptr ['):].rstrip(']')))

def p_correct(s):
    s = s.strip()
    if s.startswith('0x'):
        return 'ABS', None
    if ' - ' in s:
        b, t = s.split(' - ', 1)
        return b.strip(), -int(t, 16) if t.startswith('0x') else -int(t, 10)
    if ' + ' in s:
        b, t = s.split(' + ', 1)
        return b.strip(), int(t, 16) if t.startswith('0x') else int(t, 10)
    return s, 0

def p_naive(s):
    if s.startswith('0x'):
        return 'ABS', None
    if '+' in s:
        b, t = s.split('+')
        try:
            return b.strip(), int(t.strip(), 16)
        except ValueError:
            return b.strip(), 0
    return s.strip(), 0

TARGETS = (3879, 46, 275, 4200, 4200 - 340, 3428, 2969)

def cells(parser, symonly):
    rows = [r for r in raw if (r[1] in CLS or not symonly)]
    g = collections.defaultdict(list)
    for a, v, inner in rows:
        base, disp = parser(inner)
        mdd = mdo(v)
        bk = base if base in ('esp', 'ebp', 'ABS') else 'reg'
        dk = 'none' if disp is None else ('zero' if disp == 0 else 'nz')
        mk = '?' if mdd is None else ('zero' if mdd == 0 else 'nz')
        g[(bk, dk, mk)].append(a)
    return g, len(rows)

report = []
for pname, par in (('correct', p_correct), ('naive', p_naive)):
    for symonly in (True, False):
        g, n = cells(par, symonly)
        uni = '954' if symonly else '1214'
        keys = sorted(g)
        print('== parser=%s universe=%s n=%d  cells=%d ==' % (pname, uni, n, len(keys)))
        for k in keys:
            print('   %-24s %d' % (str(k), len(g[k])))
        hits = collections.defaultdict(list)
        for r in range(1, min(len(keys), 12) + 1):
            for c in itertools.combinations(keys, r):
                s = sum(len(g[x]) for x in c)
                if s in TARGETS:
                    hits[s].append(c)
        print('   subset-sum hits:')
        if not hits:
            print('     NONE for targets %s' % (TARGETS,))
        for t in sorted(hits):
            best = hits[t][:4]
            for c in best:
                print('     %-5d = %s' % (t, ' + '.join('%s(%d)' % (x, len(g[x])) for x in c)))
            if len(hits[t]) > 4:
                print('     %-5d ... %d more combinations' % (t, len(hits[t]) - 4))
        report.append((pname, uni, n, {t: len(v) for t, v in hits.items()}))
        print()

print('== summary of achievable targets ==')
for pname, uni, n, hits in report:
    print('  %-8s %-5s n=%-5d %s' % (pname, uni, n, hits))
