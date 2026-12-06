"""R234 m17 (rule D): main-session recompute of audit #771's decisive claim.

Auditor claim A: R233's triple (A=3879, B=46, C=275, sum 4200) is exactly reproducible
when the census is run over the 1214 RTTI screen with
    - stack base = esp ONLY  (ebp counted as an object base)
    - absolute-base sites excluded
    - displacement parsed naively (split on '+', int(part,16); '-' unseen => offset 0)
and 4200 = 5729 - 1188(esp) - 341(abs).

My own earlier claim (m4/m7) said the triple was NOT reproducible; that measurement was
restricted to the 954-symbol universe and therefore could not see it.

This script recomputes the whole 2x2x2 matrix (universe x stack-definition x parser) from
capstone detail.disp, and states which cell reproduces the R233 triple.
"""
import sys, json, collections, capstone
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail = True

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
    if v not in SWEEP:
        continue
    for ins in md.disasm(lib.bytes_at(a, 15), a, 1):
        mem = ins.operands[0].mem
        base = ins.reg_name(mem.base) if mem.base else 'ABS'
        sites.append(dict(site=a, vt=v, base=base, disp=mem.disp, mdisp=mdo(v),
                          insym=v in CLS, opstr=ins.op_str))
        break
print('total screened sites: %d' % len(sites))

def naive_disp(s):
    """R233-style text parse: only '+' is recognised, magnitude read as hex."""
    if ' + ' in s:
        t = s.split(' + ', 1)[1].split(']')[0]
        try:
            return int(t, 16)
        except ValueError:
            return 0
    return 0

res, fails = [], []
def chk(t, c, det=''):
    res.append((t, bool(c), det))
    if not c:
        fails.append((t, det))

def matrix(stackdef, parser, universe):
    rows = [s for s in sites if universe == '1214' or s['insym']]
    g = collections.Counter()
    n = 0
    for s in rows:
        if s['base'] == 'ABS':
            g['ABS'] += 1
            continue
        if s['base'] in stackdef:
            g['STACK'] += 1
            continue
        n += 1
        disp = s['disp'] if parser == 'detail' else naive_disp(s['opstr'])
        m = s['mdisp']
        if m is None:
            g['NOCOL'] += 1
        elif disp == 0 and m == 0:
            g['A0'] += 1
        elif disp != 0 and disp == m:
            g['Aeq'] += 1
        elif disp == 0:
            g['B'] += 1
        elif m == 0:
            g['C'] += 1
        else:
            g['other'] += 1
    return g, n

target = (3879, 46, 275)
print()
print('%-22s %-8s %-8s  %s' % ('stackdef', 'parser', 'universe', 'A(A0+Aeq) / B / C / n'))
hits = []
for stackdef, sname in ((('esp', 'ebp'), 'esp+ebp'), (('esp',), 'esp-only')):
    for parser in ('detail', 'naive'):
        for universe in ('954', '1214'):
            g, n = matrix(stackdef, parser, universe)
            A = g['A0'] + g['Aeq']
            hit = (A, g['B'], g['C']) == target
            if hit:
                hits.append((sname, parser, universe, n))
            print('%-22s %-8s %-8s  A=%-5d(A0=%d,Aeq=%d) B=%-3d C=%-5d n=%-5d %s'
                  % (sname, parser, universe, A, g['A0'], g['Aeq'], g['B'], g['C'], n,
                     '<== R233 TRIPLE' if hit else ''))

chk('R1 the R233 triple (3879, 46, 275) is reproduced in exactly one cell, and that cell is'
    ' 1214 / esp-only / naive', hits == [('esp-only', 'naive', '1214', 4200)], str(hits))

# the A/B/C sum must equal the non-stack non-abs count
g, n = matrix(('esp',), 'naive', '1214')
chk('R2 in that cell A+B+C = 4200 = 5729 - 1188(esp) - 341(abs)',
    n == 4200 and g['A0'] + g['Aeq'] + g['B'] + g['C'] == 4200,
    'n=%d sum=%d' % (n, g['A0'] + g['Aeq'] + g['B'] + g['C']))

# the 5-site defect
g2, _ = matrix(('esp',), 'detail', '1214')
print()
print('naive  : A=%d B=%d C=%d' % (g['A0'] + g['Aeq'], g['B'], g['C']))
print('detail : A=%d B=%d C=%d' % (g2['A0'] + g2['Aeq'], g2['B'], g2['C']))
chk('R3 the naive/detail delta is exactly the 5 negative-displacement sites (A -5, C +5)',
    (g['A0'] + g['Aeq']) - (g2['A0'] + g2['Aeq']) == 5 and g2['C'] - g['C'] == 5,
    'dA=%d dC=%d' % ((g['A0'] + g['Aeq']) - (g2['A0'] + g2['Aeq']), g2['C'] - g['C']))

neg = [s for s in sites if ' - ' in s['opstr']]
print('negative-displacement sites: %d' % len(neg))
for s in neg:
    print('   %08x vt=%08x %-16s detail.disp=%-5d mdisp=%s insym=%s'
          % (s['site'], s['vt'], s['opstr'], s['disp'], s['mdisp'], s['insym']))
chk('R4 the 5 negative-displacement sites are ALL inside the 954 symbol set (so the naive'
    ' parser corrupts the 954 census too, not only the screen)',
    len(neg) == 5 and all(s['insym'] for s in neg),
    'n=%d insym=%s' % (len(neg), [s['insym'] for s in neg] or None))

# R5: which bucket the 5 negatives move between, on the 954 universe
g954n, _ = matrix(('esp',), 'naive', '954')
g954d, _ = matrix(('esp',), 'detail', '954')
print('954 esp-only naive : A=%d C=%d' % (g954n['A0'] + g954n['Aeq'], g954n['C']))
print('954 esp-only detail: A=%d C=%d' % (g954d['A0'] + g954d['Aeq'], g954d['C']))
chk('R5 on the 954 universe the naive parser also shifts exactly 5 sites from C to A,'
    ' so C=275 is reproducible there as well while A=3879 is not',
    (g954n['A0'] + g954n['Aeq']) - (g954d['A0'] + g954d['Aeq']) == 5
    and g954d['C'] - g954n['C'] == 5
    and g954n['C'] == 275
    and (g954n['A0'] + g954n['Aeq']) != 3879,
    'dA=%d dC=%d C954naive=%d A954naive=%d'
    % ((g954n['A0'] + g954n['Aeq']) - (g954d['A0'] + g954d['Aeq']),
       g954d['C'] - g954n['C'], g954n['C'], g954n['A0'] + g954n['Aeq']))

print()
nf = 0
for t, ok, det in res:
    print(('PASS  ' if ok else 'FAIL  ') + t + ('  [' + det + ']' if det else ''))
    nf += 0 if ok else 1
print('TOTAL %d assertions, %d FAIL' % (len(res), nf))
