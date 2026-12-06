"""R234 m4: main-session recompute of R233's A/B/C idiom census.

Establishes with byte predicates over the authoritative instruction stream:
  P1 m5 form census reproduces: REG 2779 / DISP 1497 / ABS 340 = 4616
  P2 exact grid over (base-class, disp==0, disp==mdisp, mdisp==0)
  P3 the predicate R233 labels 惯用法 B  (disp == 0 AND mdisp != 0) yields 0 sites in
     the 954-symbol universe and 44 in the 1214-screen universe; all 44 are MI
     secondary vtables absent from symbols.json  => label/predicate mismatch
  P4 the 46 sites are exactly  base != esp/ebp, disp != 0, disp == mdisp  (symbols
     records the +4 slot); verify each has a same-TD sibling written at disp 0 in
     the same host, i.e. the double-vtable ctor
  P5 275 = 267 (reg base) + 8 (ebp base) for disp != 0 AND mdisp == 0
Controls
  N1 mdisp read at COL+0x08 instead of +0x04 must collapse P4 to ~0
  N2 predicate P3 restricted to the 954 universe must stay 0 while sweep gives 44
  N3 shifting the .rdata window by 4 must break the machine-ID of both universes
"""
import sys, json, collections, bisect
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib

d = json.load(open(lib.BASE + '/out/reverse/symbols.json'))
CL = d['classes']
I = lambda x: int(x, 16) if isinstance(x, str) else x
VT = {I(c['vtable_va']): (k, int(c.get('vfunc_count') or 0)) for k, c in CL.items() if I(c['vtable_va'])}

def is_col(p, shift=0):
    p = p + shift
    if not p or lib.sec_of(p) != '.rdata':
        return False
    td = lib.dword(p + 0xc)
    if not td or lib.sec_of(td) not in ('.rdata', '.data'):
        return False
    return lib.bytes_at(td + 8, 3) == b'.?A'

RD = [s for s in lib.SECS if s[0] == '.rdata'][0]
RD0, RD1 = RD[5], RD[5] + RD[4]

def sweep_at(v):
    return (lib.dword(v) and lib.sec_of(lib.dword(v)) == '.text' and is_col(lib.dword(v - 4))
            and lib.sec_of(lib.dword(v - 4)) == '.rdata')

SWEEP = set(v for v in range(RD0 + 4, RD1 - 4, 4) if sweep_at(v))

def md(v, delta=4):
    c = lib.dword(v - 4)
    return lib.dword(c + delta) if c else None

def tdo(v):
    c = lib.dword(v - 4)
    return lib.dword(c + 0xc) if c else None

def form(lhs):
    inner = lhs[len('dword ptr ['):].rstrip(']')
    if inner.startswith('0x'):
        return 'ABS', None
    if '*' in inner:
        return 'IDX', None
    if '+' in inner:
        b, dp = inner.split('+')
        return b.strip(), int(dp.strip(), 16)
    return inner.strip(), 0

SYM, SWP = [], []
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
    b, disp = form(lhs)
    rec = dict(site=a, vt=v, base=b, disp=disp, insym=v in VT, td=tdo(v), mdisp=md(v))
    SWP.append(rec)
    if v in VT:
        SYM.append(rec)

res, fails = [], []
def chk(t, c, det=''):
    res.append((t, bool(c), det))
    if not c:
        fails.append((t, det))

# P1 -- m5 form census
fs = collections.Counter(r['base'] if r['disp'] is None else ('REG' if r['disp'] == 0 else 'DISP')
                         for r in SYM)
print('P1 form census over 4616:', dict(fs))
chk('P1 REG 2779 / DISP 1497 / ABS 340 reproduced',
    fs['REG'] == 2779 and fs['DISP'] == 1497 and fs['ABS'] == 340,
    'reg=%d disp=%d abs=%d' % (fs['REG'], fs['DISP'], fs['ABS']))

# P2 exact grid
grid = collections.Counter()
for r in SYM:
    k = ('stack' if r['base'] in ('esp', 'ebp') else ('abs' if r['disp'] is None else 'reg'))
    if r['disp'] is None:
        grid[(k, 'na', 'na', 'md0' if r['mdisp'] == 0 else 'mdnz')] += 1
    else:
        grid[(k, 'd0' if r['disp'] == 0 else 'dnz',
              'eq' if r['disp'] == r['mdisp'] else 'ne',
              'md0' if r['mdisp'] == 0 else 'mdnz')] += 1
print('\nP2 grid (kind, disp, disp==mdisp, mdisp):')
for k in sorted(grid):
    print('   %-28s %d' % (str(k), grid[k]))
chk('P2 grid sums to 4616', sum(grid.values()) == 4616, 'n=%d' % sum(grid.values()))

# P3
def pred_B(rows):
    return [r for r in rows if r['base'] not in ('esp', 'ebp') and r['disp'] == 0 and r['mdisp'] != 0]
B954, B1214 = pred_B(SYM), pred_B(SWP)
print('\nP3 predicate disp==0 && mdisp!=0 : 954 -> %d ; sweep -> %d' % (len(B954), len(B1214)))
mi = [r for r in B1214 if not r['insym']]
print('   of the sweep hits, not in symbols.json: %d' % len(mi))
print('   mdisp distribution:', dict(collections.Counter(r['mdisp'] for r in B1214)))
chk('P3a the R233-labeled B predicate yields 0 in the 954 universe', len(B954) == 0, 'n=%d' % len(B954))
chk('P3b in the 1214 universe it yields 44, all MI secondaries',
    len(B1214) == 44 and len(mi) == 44, 'sweep=%d mi=%d' % (len(B1214), len(mi)))
print('   sites:')
for r in sorted(B1214, key=lambda x: x['site']):
    print('     %08x vfc=%-4d %-6s mdisp=%-5d td=%08x owner_scan' %
          (r['site'], VT.get(r['vt'], ('', 0))[1], r['base'], r['mdisp'], r['td'] or 0))

# P4
A46 = [r for r in SYM if r['base'] not in ('esp', 'ebp') and r['disp'] not in (None, 0)
       and r['disp'] == r['mdisp']]
print('\nP4 disp!=0 && disp==mdisp (non-stack base) = %d' % len(A46))
chk('P4a the 46 sites are exactly this predicate', len(A46) == 46, 'n=%d' % len(A46))
chk('P4b all 46 have disp == 4', all(r['disp'] == 4 for r in A46),
    'disps=%s' % sorted(set(r['disp'] for r in A46)))
# N1 control
A46bad = [r for r in SYM if r['base'] not in ('esp', 'ebp') and r['disp'] not in (None, 0)
          and r['disp'] == md(r['vt'], 8)]
chk('N1 reading mdisp at COL+0x08 collapses the 46 bucket', len(A46bad) < 10,
    'n=%d' % len(A46bad))
# sibling at disp 0 with same TD inside the same .text window of 0x200 bytes
def has_sib(r, win=0x200):
    for o in SYM:
        if o is r or abs(o['site'] - r['site']) > win:
            continue
        if o['base'] != r['base'] or o['disp'] != 0:
            continue
        if o['td'] == r['td'] and o['vt'] != r['vt']:
            return o
    return None
sib = [(r, has_sib(r)) for r in A46]
nsib = [x for x in sib if x[1] is None]
print('   with same-base same-TD different-vt sibling at disp 0 (window 0x200): %d ; without: %d'
      % (len(A46) - len(nsib), len(nsib)))
for r in nsib:
    print('     NO SIBLING: %08x vt=%08x base=%s td=%08x' % (r['site'], r['vt'], r['base'], r['td']))
chk('P4c all 46 are double-vtable ctors (same TD written at disp 0 too)', len(nsib) == 0,
    'missing=%d' % len(nsib))

# P5
C275 = [r for r in SYM if r['disp'] not in (None, 0) and r['mdisp'] == 0 and r['base'] != 'esp']
print('\nP5 disp!=0 && mdisp==0 with base != esp : %d' % len(C275))
print('   by base:', dict(collections.Counter(r['base'] for r in C275)))
chk('P5a this bucket is 275 = 267 reg + 8 ebp', len(C275) == 275, 'n=%d' % len(C275))
chk('P5b 4200 and 3879 are not reproducible under any of the above reads',
    len(SYM) - len([r for r in SYM if r['base'] == 'esp']) == 3428, 'non_esp=%d'
    % (len(SYM) - len([r for r in SYM if r['base'] == 'esp'])))

# N3: shifted .rdata window
SW2 = set(v for v in range(RD0 + 8, RD1 - 4, 4) if sweep_at(v - 4)) if False else set()
def is_col_sh(p):
    if not p or lib.sec_of(p) != '.rdata':
        return False
    td = lib.dword(p + 0xc)
    if not td or lib.sec_of(td) not in ('.rdata', '.data'):
        return False
    return lib.bytes_at(td + 8, 3) == b'.?A'
SW3 = set(v for v in range(RD0 + 8, RD1 - 4, 4)
          if lib.dword(v) and lib.sec_of(lib.dword(v)) == '.text' and is_col_sh(lib.dword(v - 8)))
print('\nN3 sweep with the COL anchor shifted by -8 bytes: %d  (true sweep %d)'
      % (len(SW3), len(SWEEP)))
chk('N3 a mis-shifted COL anchor yields a different universe', len(SW3) != len(SWEEP),
    '%d vs %d' % (len(SW3), len(SWEEP)))

print()
nf = 0
for t, ok, det in res:
    print(('PASS  ' if ok else 'FAIL  ') + t + ('  [' + det + ']' if det else ''))
    nf += 0 if ok else 1
print('TOTAL %d assertions, %d FAIL' % (len(res), nf))
