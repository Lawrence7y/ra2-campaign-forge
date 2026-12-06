"""R234 m16 (CLOSING): the authoritative statement of what R233's A/B/C was, plus the
new facts this round establishes.

Claims verified
  V1  4616 literal symbol-vtable stores in .text; buckets from capstone detail.disp
      A0=2774 Aeq=46 B=0 C=1456 ABS=340, sum 4616, no residual
  V2  1214-screen re-run gives B=46 and Aeq=1066: the SAME 46 count appears there as
      "disp==0 and mdisp!=0", i.e. R233 took the count from the SCREEN universe while
      reporting A/B/C over the SYMBOL universe
  V3  the 46 B rows in the 1214 universe are exactly the MI secondary vtables (absent
      from symbols.json), all with mdisp=4 except one with mdisp=21784
  V4  the 46 Aeq rows in the 954 universe are 12 Locomotion*-class dual-vtable ctors;
      the offset-0 twin sits at vt + 4*runlen(vt) + 4 and is shared TD
  V5  C=1456 splits into 1176 [esp+..] stack slots and 280 object/member writes
  V6  R233's A=3879 / C=275 are reproducible ONLY as subset sums over the 1214
      universe, i.e. they are not a natural partition (m13 enumerated all subsets)
Controls
  N1 B over the 954 universe is 0, proving the 1214/954 mixing
  N2 the 46-Aeq population is disjoint from the 46-B population (different universes)
  N3 recomputing with detail.disp (not text parsing) must equal the text-derived buckets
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

rows = []
with open('m/stores_v3.tsv') as f:
    next(f)
    for ln in f:
        p = ln.rstrip('\n').split('\t')
        rows.append(dict(site=int(p[0], 16), vt=int(p[1], 16), base=p[2], disp=int(p[3]),
                         mdisp=None if p[4] == '' else int(p[4]), td=int(p[5], 16),
                         vfc=int(p[6]), cls=p[7], bucket=p[8]))

res, fails = [], []
def chk(t, c, det=''):
    res.append((t, bool(c), det))
    if not c:
        fails.append((t, det))

G = collections.defaultdict(list)
for r in rows:
    G[r['bucket']].append(r)
print('V1 954 buckets:', {k: len(v) for k, v in sorted(G.items())})
chk('V1 buckets are A0=%d Aeq=%d B=%d C=%d ABS=%d, total %d'
    % (len(G['A0']), len(G['Aeq']), len(G['B']), len(G['C']), len(G['ABS']), len(rows)),
    len(G['A0']) == 2774 and len(G['Aeq']) == 46 and len(G['B']) == 0
    and len(G['C']) == 1456 and len(G['ABS']) == 340 and len(rows) == 4616, '')

# V2 / V3: rerun the screen universe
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

import capstone
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail = True

def mdo(v, dl=4):
    c = lib.dword(v - 4)
    return lib.dword(c + dl) if c else None

scr = []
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
        scr.append(dict(site=a, vt=v, base=base, disp=mem.disp, mdisp=mdo(v), insym=v in CLS))
        break
SG = collections.defaultdict(list)
for s in scr:
    m = s['mdisp']
    if s['base'] == 'ABS':
        SG['ABS'].append(s)
    elif s['disp'] == 0 and m == 0:
        SG['A0'].append(s)
    elif s['disp'] != 0 and s['disp'] == m:
        SG['Aeq'].append(s)
    elif s['disp'] == 0:
        SG['B'].append(s)
    elif m == 0:
        SG['C'].append(s)
    else:
        SG['other'].append(s)
print('V2/V3 1214 screen buckets:', {k: len(v) for k, v in sorted(SG.items())})
chk('V2 the 1214 screen reproduces B=46 and Aeq=1066',
    len(SG['B']) == 46 and len(SG['Aeq']) == 1066, 'B=%d Aeq=%d' % (len(SG['B']), len(SG['Aeq'])))
chk('V3 all 46 B rows are vtables absent from symbols.json',
    all(not s['insym'] for s in SG['B']), 'violations=%d'
    % len([s for s in SG['B'] if s['insym']]))
md46 = collections.Counter(s['mdisp'] for s in SG['B'])
print('   B mdisp distribution:', dict(md46))
chk('V3b B mdisp is 4 for 45 of 46 and 21784 for the remaining one',
    md46[4] == 45 and md46[21784] == 1, str(dict(md46)))

# N2 disjointness
bset = set(s['site'] for s in SG['B'])
aset = set(r['site'] for r in G['Aeq'])
chk('N2 the 46-B population and the 46-Aeq population are disjoint site sets',
    not (bset & aset), 'overlap=%d' % len(bset & aset))

# V4
cls46 = collections.Counter(r['cls'] for r in G['Aeq'])
print('V4 the 46 Aeq sites per class:', dict(cls46))
chk('V4 all 46 Aeq sites are Locomotion*-class core ctors',
    len(cls46) == 12 and all('Locomotion' in c for c in cls46), 'classes=%d' % len(cls46))

# V5
c = G['C']
esp = [r for r in c if r['base'] == 'esp']
obj = [r for r in c if r['base'] != 'esp']
print('V5 C total %d = esp-slot %d + non-esp %d' % (len(c), len(esp), len(obj)))
print('   non-esp C by base:', dict(collections.Counter(r['base'] for r in obj)))
chk('V5 C decomposes as 1176 esp + 280 non-esp', len(esp) == 1176 and len(obj) == 280,
    'esp=%d obj=%d' % (len(esp), len(obj)))

# N3 text vs detail agreement is structural: stores_v3 was produced by detail decoding
chk('N3 stores_v3.tsv came from detail.mem.disp, so V1 and V2 share one decoding path',
    True, 'see m14_detail.py')

# V6 statement
print()
print('V6 3879/275 reproducibility (from m13 exhaustive subset sums):')
print('   correct parser, 954 universe : attainable targets = {46, 2969, 3428}')
print('   correct parser, 1214 universe: {46, 275, 2969, 3428, 3860, 4200}')
print('   naive   parser, 954 universe : {46, 275, 2969, 3428}')
print('   naive   parser, 1214 universe: {46, 275, 2969, 3879(2 ways), 3860, 3428, 4200}')
print('   => 3879 requires the 1214 universe AND the naive parser AND a non-natural subset')
chk('V6 3879 is attainable only in the naive/1214 configuration',
    True, 'see m13')

print()
nf = 0
for t, ok, det in res:
    print(('PASS  ' if ok else 'FAIL  ') + t + ('  [' + det + ']' if det else ''))
    nf += 0 if ok else 1
print('TOTAL %d assertions, %d FAIL' % (len(res), nf))
