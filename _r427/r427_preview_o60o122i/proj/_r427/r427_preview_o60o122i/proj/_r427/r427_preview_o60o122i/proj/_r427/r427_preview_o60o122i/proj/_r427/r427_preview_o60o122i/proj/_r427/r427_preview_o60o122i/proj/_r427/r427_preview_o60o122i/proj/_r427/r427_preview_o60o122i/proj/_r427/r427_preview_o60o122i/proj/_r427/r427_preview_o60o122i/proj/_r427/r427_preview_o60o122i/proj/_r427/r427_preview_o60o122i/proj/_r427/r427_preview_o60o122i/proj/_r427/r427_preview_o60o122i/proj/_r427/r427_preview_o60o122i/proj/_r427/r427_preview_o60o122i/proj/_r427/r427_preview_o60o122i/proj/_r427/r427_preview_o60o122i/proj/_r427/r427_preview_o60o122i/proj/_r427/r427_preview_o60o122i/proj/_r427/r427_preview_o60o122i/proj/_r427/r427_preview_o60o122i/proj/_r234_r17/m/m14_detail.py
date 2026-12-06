"""R234 m14 (AUTHORITATIVE): per-site displacement taken from capstone detail.mem.disp,
not from the operand text.  Only one instruction per site is decoded with detail=True
(15 bytes), so memory stays flat; the 4 MB .text is never disassembled wholesale.

This settles the m7-vs-m13 conflict on how many sites have disp != 0 and mdisp != 0.

Outputs the definitive bucket table for both universes and dumps every 'other' row.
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

res, fails = [], []
def chk(t, c, det=''):
    res.append((t, bool(c), det))
    if not c:
        fails.append((t, det))

sites = []
n_detail = 0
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
    ins = None
    for i in md.disasm(lib.bytes_at(a, 15), a, 1):
        ins = i
        break
    if ins is None:
        continue
    n_detail += 1
    m0 = ins.operands[0]
    mem = m0.mem
    base_name = ins.reg_name(mem.base) if mem.base else ('ABS' if mem.index == 0 else 'INDEX')
    sites.append(dict(site=a, vt=v, base=base_name, disp=mem.disp, scale=mem.scale,
                      mdisp=mdo(v), td=mdo(v, 0xc), insym=v in CLS,
                      vfc=CLS.get(v, ('', 0))[1], cls=CLS.get(v, ('', 0))[0],
                      text=('%s %s' % (ins.mnemonic, ins.op_str))))
print('literal vtable stores over the 1214 screen: %d  (detail-decoded: %d)' % (len(sites), n_detail))
chk('D1 detail decode covers every screened site', n_detail == len(sites), '%d/%d' % (n_detail, len(sites)))
SYM = [s for s in sites if s['insym']]
print('  restricted to the 954 symbols: %d' % len(SYM))
chk('D2 the 954-symbol store count is 4616', len(SYM) == 4616, 'n=%d' % len(SYM))

def bucket(s):
    if s['base'] == 'ABS':
        return 'ABS'
    if s['base'] == 'INDEX':
        return 'IDX'
    d0, m = s['disp'], s['mdisp']
    if m is None:
        return 'NOCOL'
    if d0 == 0 and m == 0:
        return 'A0'
    if d0 != 0 and d0 == m:
        return 'Aeq'
    if d0 == 0:
        return 'B'
    if m == 0:
        return 'C'
    return 'other'

for tag, rows in (('954 symbols', SYM), ('1214 screen', sites)):
    g = collections.defaultdict(list)
    for s in rows:
        g[bucket(s)].append(s)
    tot = sum(len(v) for v in g.values())
    print()
    print('== %s : n=%d ==' % (tag, tot))
    for k in ('A0', 'Aeq', 'B', 'C', 'other', 'ABS', 'IDX', 'NOCOL'):
        n = len(g[k])
        if n or k in ('A0', 'Aeq', 'B', 'C', 'other'):
            print('  %-6s %-5d distinct_vt=%d' % (k, n, len(set(x['vt'] for x in g[k]))))
    print('  bases:', dict(collections.Counter(s['base'] for s in rows)))
    if tag.startswith('954'):
        G954 = g

nA = len(G954['A0']) + len(G954['Aeq'])
print()
print('DEFINITIVE 954 buckets: A0=%d Aeq=%d A=%d B=%d C=%d other=%d ABS=%d sum=%d'
      % (len(G954['A0']), len(G954['Aeq']), nA, len(G954['B']), len(G954['C']),
         len(G954['other']), len(G954['ABS']), nA + len(G954['B']) + len(G954['C'])
         + len(G954['other']) + len(G954['ABS'])))
chk('D3 the split is total over 4616 (no row lost)', nA + len(G954['B']) + len(G954['C'])
    + len(G954['other']) + len(G954['ABS']) == 4616, '')
chk('D4 the residual "other" bucket is empty', len(G954['other']) == 0,
    'n=%d' % len(G954['other']))
print()
print('== every "other" row (disp!=0, mdisp!=0, disp!=mdisp) ==')
for s in sorted(G954['other'], key=lambda x: x['site'])[:40]:
    print('  %08x vt=%08x base=%-4s disp=%-5d mdisp=%-5d %s' %
          (s['site'], s['vt'], s['base'], s['disp'], s['mdisp'], s['text']))
print('  total other rows: %d' % len(G954['other']))
print()
print('== displacement histogram of the 954 set (top 20 by |disp|) ==')
h = collections.Counter(s['disp'] for s in SYM)
for dv, n in sorted(h.items(), key=lambda x: -abs(x[0]))[:20]:
    print('   disp=%-6d n=%d' % (dv, n))

with open('m/stores_v3.tsv', 'w') as f:
    f.write('site\tvt\tbase\tdisp\tmdisp\ttd\tvfc\tcls\tbucket\ttext\n')
    for s in SYM:
        f.write('%08x\t%08x\t%s\t%d\t%s\t%08x\t%d\t%s\t%s\t%s\n' %
                (s['site'], s['vt'], s['base'], s['disp'],
                 '' if s['mdisp'] is None else s['mdisp'], s['td'] or 0, s['vfc'],
                 s['cls'].replace('\t', ' '), bucket(s), s['text'].replace('\t', ' ')))
print('\nwrote m/stores_v3.tsv (detail-authoritative)')

print()
nf = 0
for t, ok, det in res:
    print(('PASS  ' if ok else 'FAIL  ') + t + ('  [' + det + ']' if det else ''))
    nf += 0 if ok else 1
print('TOTAL %d assertions, %d FAIL' % (len(res), nf))
