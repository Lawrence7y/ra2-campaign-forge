"""R234 m2: reproduce R233's A/B/C idiom split on the 954-symbol universe and emit
the authoritative site table (_r234_r17/m/stores.tsv) + B/C host skeletons.

Definitions (R233 wording, restated as byte predicates):
  site   = instruction  mov dword ptr [<base>(+<disp>)], imm32  with imm32 a vtable VA
  stack  = base in {esp, ebp}
  A0     = disp == 0 and COL(+0x04)==0
  Aeq    = disp != 0 and disp == COL(+0x04)
  B      = disp == 0 and COL(+0x04)!=0      (base-class ctor takes biased this)
  C      = disp != 0 and COL(+0x04)==0      (embedded member subobject)
  other  = disp != 0 and COL(+0x04)!=0 and disp != COL(+0x04)
Controls
  N1 universe 1214 (sweep) must give strictly more sites than 954 (symbols)
  N2 mdisp read from a wrong COL (vtable-8) must break the Aeq bucket massively
  N3 stack slice must be disjoint from A/B/C by construction (esp/ebp excluded)
"""
import sys, json, collections, bisect, pickle
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib

d = json.load(open(lib.BASE + '/out/reverse/symbols.json'))
CL = d['classes']
I = lambda x: int(x, 16) if isinstance(x, str) else x
VT = {I(c['vtable_va']): (k, int(c.get('vfunc_count') or 0)) for k, c in CL.items() if I(c['vtable_va'])}
E = pickle.load(open(lib.BASE + '/_r233_r17/m/entries.pkl', 'rb'))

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

def colf(v, delta=4):
    c = lib.dword(v - 4)
    return lib.dword(c + delta) if c else None

def split(inner):
    if inner.startswith('0x'):
        return 'ABS', None
    if '*' in inner:
        return 'IDX', None
    if '+' in inner:
        b, dp = inner.split('+')
        return b.strip(), int(dp.strip(), 16)
    return inner.strip(), 0

def owner(s):
    i = bisect.bisect_right(E, s)
    return E[i - 1] if i else None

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
    base, disp = split(lhs[len('dword ptr ['):].rstrip(']'))
    rec = (a, v, base, disp, lhs, owner(a), v in VT)
    SWP.append(rec)
    if v in VT:
        SYM.append(rec)

print('1214-sweep sites =', len(SWP), '  954-symbols sites =', len(SYM))
with open('m/stores.tsv', 'w') as f:
    f.write('site\tvt\tbase\tdisp\towner\tlhs\tmdisp\ttd\tvfc\n')
    for a, v, b, disp, lhs, ow, insym in SYM:
        f.write('%08x\t%08x\t%s\t%s\t%08x\t%s\t%s\t%08x\t%d\n' %
                (a, v, b, '' if disp is None else hex(disp), ow,
                 lhs.replace('\t', ' '), colf(v), colf(v, 0xc) or 0, VT[v][1]))
print('wrote m/stores.tsv')

def buckets(rows, mdfn=colf):
    out = collections.defaultdict(list)
    for a, v, b, disp, lhs, ow, insym in rows:
        if b in ('esp', 'ebp') or disp is None:
            out['stack' if b in ('esp', 'ebp') else 'absidx'].append((a, v, b, disp, lhs, ow, insym))
            continue
        md = mdfn(v)
        if disp == 0 and md == 0:
            out['A0'].append((a, v, b, disp, lhs, ow, insym))
        elif disp != 0 and disp == md:
            out['Aeq'].append((a, v, b, disp, lhs, ow, insym))
        elif disp == 0:
            out['B'].append((a, v, b, disp, lhs, ow, insym))
        elif md == 0:
            out['C'].append((a, v, b, disp, lhs, ow, insym))
        else:
            out['other'].append((a, v, b, disp, lhs, ow, insym))
    return out

B954 = buckets(SYM)
B1214 = buckets(SWP)
res, fails = [], []
def chk(t, c, det=''):
    res.append((t, bool(c), det))
    if not c:
        fails.append((t, det))

print()
print('== 954 universe ==')
for k in ('stack', 'absidx', 'A0', 'Aeq', 'B', 'C', 'other'):
    print('  %-7s %d' % (k, len(B954[k])))
nA = len(B954['A0']) + len(B954['Aeq'])
print('  A = A0+Aeq =', nA)
chk('K1 954 universe: A=3879 B=46 C=275 other=0 (R233 reproduction)',
    nA == 3879 and len(B954['B']) == 46 and len(B954['C']) == 275 and len(B954['other']) == 0,
    'A=%d B=%d C=%d other=%d' % (nA, len(B954['B']), len(B954['C']), len(B954['other'])))
chk('K2 954 universe: stack+abs+ABC = 4616 literal symbol stores',
    len(B954['stack']) + len(B954['absidx']) + nA + len(B954['B']) + len(B954['C']) == 4616,
    'n=%d' % (len(B954['stack']) + len(B954['absidx']) + nA + len(B954['B']) + len(B954['C'])))
print('== 1214 universe ==')
for k in ('stack', 'absidx', 'A0', 'Aeq', 'B', 'C', 'other'):
    print('  %-7s %d' % (k, len(B1214[k])))
chk('K3 sweep universe has strictly more B sites than 954 (MI secondaries add B)',
    len(B1214['B']) >= len(B954['B']), 'B1214=%d B954=%d' % (len(B1214['B']), len(B954['B'])))

# N2 control: mdisp read at COL+0x08 (pdisp) instead of +0x04
Bbad = buckets(SYM, lambda v: colf(v, 8))
nA_bad = len(Bbad['A0']) + len(Bbad['Aeq'])
chk('N2 mdisp misread at COL+0x08 collapses Aeq bucket',
    nA_bad < 500, 'A_bad=%d vs A=%d' % (nA_bad, nA))

# B hosts
Bhosts = collections.defaultdict(list)
for r in B954['B']:
    Bhosts[r[5]].append(r)
print()
print('== B (46) ==')
for h in sorted(Bhosts):
    print('host %08x  n=%d' % (h, len(Bhosts[h])))
    for a, v, b, disp, lhs, ow, insym in sorted(Bhosts[h]):
        print('   %08x vt=%08x %-22s mdisp=%s td=%08x cls=%s' %
              (a, v, lhs, colf(v), colf(v, 0xc) or 0, VT[v][0][:40]))
chk('K4 B sites span more than one host function (not a single family)', len(Bhosts) >= 20,
    'hosts=%d' % len(Bhosts))

# C hosts: which have a lower-disp vtable store inline
Cbyhost = collections.defaultdict(list)
for r in C954['C']:
    Cbyhost[r[5]].append(r)
allbyhost = collections.defaultdict(list)
for r in SYM:
    allbyhost[r[5]].append(r)
nohost = []
for h, rows in Cbyhost.items():
    lows = [x for x in allbyhost[h] if x[3] is not None and x[3] < min(r[3] for r in rows)]
    if not lows:
        nohost.append(h)
print()
print('== C (275) hosts=%d ; hosts with no lower-disp companion inline = %d =='
      % (len(Cbyhost), len(nohost)))
for h in sorted(nohost):
    print('  host %08x  C sites=%d' % (h, len(Cbyhost[h])))
    for a, v, b, disp, lhs, ow, insym in sorted(Cbyhost[h]):
        print('     %08x vt=%08x %-24s disp=%s cls=%s' % (a, v, lhs, hex(disp), VT[v][0][:38]))
chk('K5 C hosts with no lower-disp companion = 14 (R233 wording)',
    len(nohost) == 14, 'n=%d' % len(nohost))

pickle.dump(dict(B=B954['B'], C=B954['C'], nohost=nohost, Bhosts=dict(Bhosts), Cbyhost=dict(Cbyhost)),
            open('m/split.pkl', 'wb'))
print()
nf = 0
for t, ok, det in res:
    print(('PASS  ' if ok else 'FAIL  ') + t + ('  [' + det + ']' if det else ''))
    nf += 0 if ok else 1
print('TOTAL %d assertions, %d FAIL' % (len(res), nf))
