"""R234 m1: rebuild the R233 A/B/C idiom split exactly, with a contingency table
over (base-kind, disp, COL.mdisp) for every literal vtable store in .text.
Purpose: pin down what the '46 条惯用法 B' actually are before pairing base ctors.
Controls: (1) esp/ebp-only stack slice must be excluded by the A/B/C definition;
(2) disp==mdisp nonzero bucket size vs R233 'A=3879'; (3) 954 vs 1214 universe sizes.
"""
import sys, json, collections, bisect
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
print('sweep(1214 universe) =', len(SWEEP), ' symbols(954) =', len(VT))
print('sweep - symbols =', len(SWEEP - set(VT)), ' symbols - sweep =', len(set(VT) - SWEEP))

def mdisp(v):
    c = lib.dword(v - 4)
    return lib.dword(c + 4) if c else None

def tdof(v):
    c = lib.dword(v - 4)
    return lib.dword(c + 0xc) if c else None

def split(inner):
    if inner.startswith('0x'):
        return 'ABS', None
    if '*' in inner:
        return 'IDX', None
    if '+' in inner:
        b, dp = inner.split('+')
        return b.strip(), int(dp.strip(), 16)
    return inner.strip(), 0

rows = []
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
    base, disp = split(lhs[len('dword ptr ['):].rstrip(']'))
    rows.append((a, v, base, disp, lhs, v in VT))
print('literal stores of sweep vtables:', len(rows))

CT = collections.Counter()
for a, v, b, disp, lhs, insym in rows:
    md = mdisp(v)
    if disp is None:
        key = ('ABSIDX', b, None, md if md is not None else -1)
    else:
        key = (('stack' if b in ('esp', 'ebp') else 'obj'), disp == 0, disp == md, md, insym)
    CT[key] += 1
print()
print('== contingency (base, disp==0, disp==mdisp, mdisp, in_symbols) ==')
for k, n in sorted(CT.items(), key=lambda x: -x[1]):
    print('  %-58s %d' % (k, n))

print()
stackn = sum(n for k, n in CT.items() if k[0] == 'stack')
absn = sum(n for k, n in CT.items() if k[0] == 'ABSIDX')
obj = [r for r in rows if r[2] not in ('esp', 'ebp') and r[3] is not None]
print('stack(esp/ebp)=%d  abs/idx=%d  reg-disp(obj)=%d  sum=%d' % (stackn, absn, len(obj), len(rows)))

A0 = [r for r in obj if r[3] == 0 and mdisp(r[1]) == 0]
Aeq = [r for r in obj if r[3] != 0 and r[3] == mdisp(r[1])]
Bq = [r for r in obj if r[3] == 0 and mdisp(r[1]) != 0]
Cq = [r for r in obj if r[3] != 0 and mdisp(r[1]) == 0]
OTH = [r for r in obj if r[3] != 0 and mdisp(r[1]) != 0 and r[3] != mdisp(r[1])]
print()
print('obj-form split: A0(disp=0,md=0)=%d  Aeq(0!=disp==md)=%d  B(disp=0,md!=0)=%d  C(disp!=0,md=0)=%d  other(disp!=0,md!=0,!=)=%d  total=%d'
      % (len(A0), len(Aeq), len(Bq), len(Cq), len(OTH), len(obj)))
print('R233 wording: A=3879? %d ; B=46? %d ; C=275? %d' % (len(A0) + len(Aeq), len(Bq), len(Cq)))
print()
print('== B rows (disp==0, mdisp!=0, non-stack base) ==')
for a, v, b, disp, lhs, insym in sorted(Bq):
    print('  %08x vt=%08x %-30s mdisp=%d td=%08x sym=%s' % (a, v, lhs, mdisp(v), tdof(v) or 0, insym))
print()
md_ct = collections.Counter(mdisp(v) for a, v, b, disp, lhs, insym in Aeq)
print('Aeq mdisp distribution:', dict(sorted(md_ct.items())))
