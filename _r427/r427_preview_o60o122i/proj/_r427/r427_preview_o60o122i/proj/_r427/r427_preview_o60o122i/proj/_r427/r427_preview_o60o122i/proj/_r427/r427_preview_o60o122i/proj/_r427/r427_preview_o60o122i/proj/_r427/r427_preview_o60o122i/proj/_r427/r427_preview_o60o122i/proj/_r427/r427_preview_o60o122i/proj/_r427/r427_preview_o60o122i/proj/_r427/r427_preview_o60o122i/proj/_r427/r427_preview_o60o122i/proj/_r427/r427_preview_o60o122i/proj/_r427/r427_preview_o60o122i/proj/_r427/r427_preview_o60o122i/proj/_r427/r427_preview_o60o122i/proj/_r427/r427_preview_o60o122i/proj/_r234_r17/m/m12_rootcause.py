"""R234 m12 (decisive): root-cause the R233 A/B/C triple and restate the true census.

Root cause hypothesis
  R233's store classifier split the operand string on '+' and then did int(part, 16).
  capstone renders small displacements in DECIMAL ('esp + 12', 'esi + 4') and large
  ones in HEX ('eax + 0x10'), and renders negative displacements with '-' ('eax - 8').
  Consequences
    (i)  decimal displacements >= 10 were read as hexadecimal  => disp corrupted
    (ii) a '-' displacement has no '+', so it fell into the offset-0 bucket => disp 0

Evidence chain
  E1  count of sites whose decimal-looking displacement is >= 10
  E2  buggy parse reproduces R233's REG=2779 / DISP=1497 exactly
  E3  correct parse gives 2774 / 1502 ; difference is exactly the 5 negative sites
  E4  correct bucket totals 4616 with A0=2774 Aeq=46 B=0 C=1456 ABS=340
  E5  the 46 Aeq sites all belong to the 12 Locomotion classes (dual vtable ctors)
Controls
  N1 buggy parse must produce a different Aeq/A0 split than the correct one
  N2 forcing the COL+0x04 read to a wrong offset collapses Aeq to 0
  N3 the 5 negative sites must be inside the 4616 (not dropped)
"""
import sys, json, collections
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
    inner = lhs[len('dword ptr ['):].rstrip(']')
    raw.append((a, v, inner))

SYMRAW = [r for r in raw if r[1] in CLS]
print('sites over 1214 screen: %d ; restricted to the 954 symbols: %d' % (len(raw), len(SYMRAW)))

def parse_correct(inner):
    s = inner.strip()
    if s.startswith('0x'):
        return 'ABS', None, 'abs'
    neg = False
    if ' - ' in s:
        s, tail = s.split(' - ', 1)
        neg = True
    elif ' + ' in s:
        s, tail = s.split(' + ', 1)
    else:
        return s, 0, 'reg'
    val = int(tail, 16) if tail.startswith('0x') else int(tail, 10)
    return s, (-val if neg else val), 'disp'

def parse_buggy(inner):
    """Reconstructed R233 splitter: split on '+', int(dp,16), '-' not handled."""
    s = inner
    if s.startswith('0x'):
        return 'ABS', None, 'abs'
    if '+' in s:
        b, dp = s.split('+')
        try:
            return b.strip(), int(dp.strip(), 16), 'disp'
        except ValueError:
            return b.strip(), 0, 'reg'
    return s.strip(), 0, 'reg'

res, fails = [], []
def chk(t, c, det=''):
    res.append((t, bool(c), det))
    if not c:
        fails.append((t, det))

# E1
misread = 0
negsites = []
for a, v, inner in SYMRAW:
    if ' + ' in inner:
        tail = inner.split(' + ', 1)[1].strip()
        if not tail.startswith('0x') and int(tail, 10) >= 10:
            misread += 1
    if ' - ' in inner:
        negsites.append((a, v, inner))
print('\nE1 decimal displacements >= 10 (misread as hex by R233): %d' % misread)
print('   negative-displacement sites (silently folded to offset 0 by R233): %d' % len(negsites))
for a, v, inner in negsites:
    print('     %08x vt=%08x  %-14s  %s' % (a, v, inner, lib.fmt(lib.insn_at(a))))
chk('E1a a non-trivial number of decimal displacements were misread', misread > 50,
    'n=%d' % misread)
chk('E1b the negative-displacement sites exist and are few', len(negsites) == 5,
    'n=%d' % len(negsites))

# E2/E3: reproduce both parsers
def census(parser, rows):
    g = collections.Counter()
    detail = collections.defaultdict(list)
    for a, v, inner in rows:
        base, disp, kind = parser(inner)
        md = mdo(v)
        if kind == 'abs':
            g['ABS'] += 1
            continue
        if kind == 'reg':
            g['OFF0'] += 1
            key = 'A0' if md == 0 else 'B'
        elif disp == 0:
            g['OFF0'] += 1
            key = 'A0' if md == 0 else 'B'
        elif disp == md:
            key = 'Aeq'
        elif md == 0:
            key = 'C'
        else:
            key = 'other'
        g[key] += 1
        if key == 'other':
            detail['other'].append((a, v, inner, disp, md))
    return g, detail

gb, db = census(parse_buggy, SYMRAW)
gc, dc = census(parse_correct, SYMRAW)
print('\nE2 buggy parse  : OFF0(=REG in R233)=%d  Aeq/other-disp buckets=%s'
      % (gb['OFF0'], {k: gb[k] for k in ('A0', 'Aeq', 'B', 'C', 'other', 'ABS')}))
print('E3 correct parse: OFF0(=REG in R233)=%d  %s'
      % (gc['OFF0'], {k: gc[k] for k in ('A0', 'Aeq', 'B', 'C', 'other', 'ABS')}))
chk('E2 the buggy parser reproduces R233 REG=2779 exactly', gb['OFF0'] == 2779,
    'n=%d' % gb['OFF0'])
chk('E3 the correct parse gives 2774 offset-0 stores; the 5-site gap is the negative set',
    gc['OFF0'] == 2774 and gb['OFF0'] - gc['OFF0'] == len(negsites),
    '%d vs %d' % (gc['OFF0'], gb['OFF0']))
nA = gc['A0'] + gc['Aeq']
chk('E4 true buckets: A0=%d Aeq=%d A=%d B=%d C=%d ABS=%d other=0 sum=%d'
    % (gc['A0'], gc['Aeq'], nA, gc['B'], gc['C'], gc['ABS']),
    nA == 2820 and gc['B'] == 0 and gc['C'] == 1456 and gc['ABS'] == 340 and gc['other'] == 0
    and (nA + gc['B'] + gc['C'] + gc['ABS']) == 4616,
    'A=%d B=%d C=%d ABS=%d other=%d' % (nA, gc['B'], gc['C'], gc['ABS'], gc['other']))
chk('E4b R233 triple (3879/46/275) is not reproducible under either parser',
    not (nA == 3879 and gc['B'] == 46 and gc['C'] == 275)
    and not (gb['A0'] + gb['Aeq'] == 3879 and gb['B'] == 46 and gb['C'] == 275),
    'correct A=%d C=%d ; buggy A=%d C=%d' % (nA, gc['C'], gb['A0'] + gb['Aeq'], gb['C']))

# E5: the 46
a46 = []
for a, v, inner in SYMRAW:
    base, disp, kind = parse_correct(inner)
    if kind == 'disp' and disp != 0 and disp == mdo(v):
        a46.append((a, v, base, disp, CLS[v][0]))
fam = collections.Counter(c for _, _, _, _, c in a46)
print('\nE5 the %d Aeq sites, by class:' % len(a46))
for c, n in fam.most_common():
    print('   %-34s %d' % (c, n))
chk('E5 all 46 Aeq sites are Locomotion-class ctors', len(a46) == 46
    and all('Locomotion' in c for _, _, _, _, c in a46), 'n=%d' % len(a46))

# N2
bad = 0
for a, v, inner in SYMRAW:
    base, disp, kind = parse_correct(inner)
    if kind == 'disp' and disp != 0 and disp == mdo(v, 8):
        bad += 1
chk('N2 reading mdisp at COL+0x08 instead of +0x04 gives %d Aeq sites' % bad, bad == 0,
    'n=%d' % bad)
chk('N3 the 5 negative sites are inside the 4616 and were never dropped', len(SYMRAW) == 4616,
    'n=%d' % len(SYMRAW))

print()
nf = 0
for t, ok, det in res:
    print(('PASS  ' if ok else 'FAIL  ') + t + ('  [' + det + ']' if det else ''))
    nf += 0 if ok else 1
print('TOTAL %d assertions, %d FAIL' % (len(res), nf))
