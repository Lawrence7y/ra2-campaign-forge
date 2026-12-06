#!/usr/bin/env python3
"""R234 EX-AEQ46 executor: pair each disp==mdisp site with same-base [reg+0] immediate store."""
import sys, os, re, csv, collections, hashlib
BASE = '/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, os.path.join(BASE, '_r232_r17'))
import lib
from lib import bytes_at, insn_at, dword, sec_of, cfg, fmt, stream_sites

AEQ = BASE + '/_r234_r17/m/aeq46.txt'
STO = BASE + '/_r234_r17/m/stores.tsv'
OUT = BASE + '/_r234_r17/e1/out.txt'
fout = open(OUT, 'w')
A = []
F = 0
def emit(s='', stdout=True):
    fout.write(s + '\n')
    if stdout:
        print(s)
def ok(cond, label):
    global F
    A.append(label)
    if not cond:
        F += 1
    emit('ASSERT %s : %s' % ('PASS' if cond else 'FAIL', label))

REG = re.compile(r'\b(eax|ebx|ecx|edx|esi|edi|ebp|esp)\b')
STORE = re.compile(r'^dword ptr \[([^\]]+)\],\s*(0x[0-9a-fA-F]+|\d+)$')
DISP = re.compile(r'([+-])\s*(0x[0-9a-fA-F]+|\d+)')

def parse_store(i):
    a, sz, mn, op = i
    if mn != 'mov':
        return None
    m = STORE.match(op.strip())
    if not m:
        return None
    inner, imms = m.group(1), m.group(2)
    regs = REG.findall(inner)
    base = regs[0] if regs else 'ABS'
    d = DISP.search(inner)
    disp = (1 if d.group(1) == '+' else -1) * int(d.group(2), 0) if d else 0
    return dict(site=a, base=base, disp=disp, imm=int(imms, 0), insn=i)

def rtti(im):
    """COL = dword[im-4]; return (col, col+4 mdisp, col+0xc td) or (None,None,None)."""
    col = dword(im - 4)
    if col is None:
        return (None, None, None)
    return (col, dword(col + 4), dword(col + 0xc))

def hx(v):
    return 'NONE' if v is None else '%08x' % v

def linear_path(owner, site):
    """Authoritative linear instruction stream from owner to the last occurrence of site."""
    ins = list(stream_sites(owner, site + 16))
    idxs = [k for k, i in enumerate(ins) if i[0] == site]
    return ins[:(idxs[-1] + 1 if idxs else len(ins))]

def align_sibling(path, site, base):
    """Last same-base [reg+0] imm32 store on the path, with no other write to that
    base pointer in between; returns its parsed record or None. Excludes site itself."""
    cand = None
    for i in path:
        if i[0] == site:
            break
        op = i[3].strip()
        st = parse_store(i)
        if st and st['base'] == base:
            cand = st  # any same-base dword store breaks the chain
            continue
        # any other write to the same base register also breaks object identity
        m = re.match(r'^(?:mov|lea|pop|xchg|add|sub|and|or|xor)\s+\w+\s*,\s*', op)
        if m and re.search(r'\b' + base + r'\b', op.split(',', 1)[1]):
            cand = None
    return cand if cand and cand['disp'] == 0 else None

# ---- inputs ----
rows = []
for ln in open(AEQ, encoding='utf-8'):
    p = ln.split()
    if len(p) == 8 and p[0] != 'site':
        rows.append(dict(site=int(p[0], 16), vt=int(p[1], 16), base=p[2], disp=int(p[3]),
                         owner=int(p[4], 16), mdisp=int(p[5]), td=int(p[6], 16), vfc=int(p[7])))
stores = list(csv.DictReader(open(STO, encoding='utf-8'), delimiter='\t'))
store_by_site = {int(s['site'], 16): s for s in stores}
emit('INPUT aeq46.txt rows=%d sha256=%s' % (len(rows), hashlib.sha256(open(AEQ,'rb').read()).hexdigest()))
emit('INPUT stores.tsv rows=%d sha256=%s' % (len(stores), hashlib.sha256(open(STO,'rb').read()).hexdigest()))
emit('LIB endmap_ok=%s EM_STARTS=%d' % (lib.endmap_ok(), len(lib.EM_STARTS)))
ok(len(rows) == 46, 'aeq46 row count == 46')

# ---- per-site evidence ----
per = []
for r in rows:
    site, owner, base = r['site'], r['owner'], r['base']
    # authoritative near window: linear stream in [owner,site+16], last <=40 instructions before site
    win = [i for i in stream_sites(owner, site + 16) if i[0] <= site]
    win = win[-40:]
    # host-function instruction set from cfg (bounded); fallback to linear stream
    f_ins = cfg(owner, limit=3000, stop_at=frozenset())
    if site not in {i[0] for i in f_ins}:
        f_ins = list(stream_sites(owner, site + 16))
    path = linear_path(owner, site)
    all_st = []
    for i in f_ins:
        st = parse_store(i)
        if st:
            all_st.append(st)
    same = [s for s in all_st if s['base'] == base]
    edi_same = [s for s in all_st if s['base'] == 'edi']
    ali = align_sibling(path, site, base)
    z0 = [ali] if ali else []
    edi_ali = align_sibling(path, site, 'edi')
    edi_z0 = [edi_ali] if edi_ali else []
    rdata_any = [s for s in same if sec_of(s['imm']) == '.rdata']
    rdata_nonzero = [s for s in rdata_any if s['disp'] != 0]
    rdata_z0 = [s for s in z0 if sec_of(s['imm']) == '.rdata']
    sibs = []
    for s in z0:
        col, md, td = rtti(s['imm'])
        sibs.append(dict(site=s['site'], imm=s['imm'], col=col, mdisp=md, td=td, sec=sec_of(s['imm'])))
    same_td = any(s['td'] == r['td'] for s in sibs)
    per.append(dict(r=r, win=win, same=same, z0=z0, sibs=sibs, same_td=same_td,
                    edi_z0=edi_z0, rdata_any=rdata_any, rdata_nonzero=rdata_nonzero, rdata_z0=rdata_z0,
                    f_min=f_ins[0][0] if f_ins else None, f_max=f_ins[-1][0] if f_ins else None))

    emit('\n=== SITE %08x vt=%08x base=%s disp=%d owner=%08x mdisp=%d td=%08x vfc=%d ==='
         % (site, r['vt'], base, r['disp'], owner, r['mdisp'], r['td'], r['vfc']))
    ok(site in lib.EM_STARTS, 'site %08x is authoritative EM start' % site)
    srow = store_by_site.get(site)
    ok(srow is not None and int(srow['vt'], 16) == r['vt'] and int(srow['td'], 16) == r['td'],
       'site %08x row matches stores.tsv vt/td' % site)
    col, md, td = rtti(r['vt'])
    ok(col is not None and md == r['mdisp'] and td == r['td'],
       'site %08x COL(vt-4)+4==mdisp and +0xc==td' % site)
    # full window in file, short preview on stdout
    emit('WINDOW last<=40 insns before site (count=%d, %08x..%08x):' % (len(win), win[0][0] if win else 0, win[-1][0] if win else 0), stdout=False)
    for i in win:
        emit('  ' + fmt(i), stdout=False)
    emit('  [preview] ' + ' | '.join(fmt(i).strip() for i in win[-3:]))
    emit('HOST CFG span=%s..%s insns=%d' % (hx(per[-1]['f_min']), hx(per[-1]['f_max']), len(f_ins)))
    emit('SAME-BASE immediate dword stores in host function (base=%s, count=%d):' % (base, len(same)))
    for s in same:
        emit('  %08x  %-28s imm=%08x disp=%d before_site=%s sec=%s%s'
             % (s['site'], s['insn'][3], s['imm'], s['disp'], 'Y' if s['site'] <= site else 'N',
                sec_of(s['imm']), '' if s['site'] != site else '  <== SITE'))
    if sibs:
        for s in sibs:
            emit('OFFSET0_SIBLING site=%08x imm=%08x COL=%s mdisp=%s td=%s sec=%s same_td=%s'
                 % (s['site'], s['imm'], hx(s['col']), hx(s['mdisp']), hx(s['td']), s['sec'], s['td'] == r['td']))
    else:
        emit('OFFSET0_SIBLING NONE')

# ---- section 2: compact table ----
emit('\n=== SECTION 2: offset0 sibling table (46 rows) ===')
emit('site     vt       base disp owner    site_td  sibling_imm sibling_COL sibling_mdisp sibling_td verdict')
for p in per:
    r = p['r']
    if p['sibs']:
        for s in p['sibs']:
            emit('%08x %08x %s %d %08x %08x %08x %s %s %s %s'
                 % (r['site'], r['vt'], r['base'], r['disp'], r['owner'], r['td'], s['imm'],
                    hx(s['col']), hx(s['mdisp']), hx(s['td']), 'SAME_TD' if s['td'] == r['td'] else 'DIFF_TD'))
    else:
        emit('%08x %08x %s %d %08x %08x NONE NONE NONE NONE NONE'
             % (r['site'], r['vt'], r['base'], r['disp'], r['owner'], r['td']))

with0 = sum(1 for p in per if p['sibs'])
without = len(per) - with0
with_same = sum(1 for p in per if p['same_td'])
with_diff = with0 - with_same
emit('\n=== SECTION 3: summary ===')
emit('count_with_offset0_sibling = %d' % with0)
emit('count_without = %d' % without)
emit('count_with_sibling_same_td = %d' % with_same)
emit('count_with_sibling_diff_td = %d' % with_diff)
ok(with0 + without == 46, 'summary partition with+without == 46')

# ---- section 4: td groups ----
EXPECT = {0x820228: 6}
for t in [0x820248, 0x8202f8, 0x8223e8, 0x8254b8, 0x829648, 0x82c228,
          0x8399c8, 0x83f880, 0x847bf0]:
    EXPECT[t] = 4
for t in [0x844538, 0x844aa0]:
    EXPECT[t] = 2
bytd = collections.defaultdict(list)
for s in stores:
    try:
        bytd[int(s['td'], 16)].append(s)
    except ValueError:
        pass
emit('\n=== SECTION 4: 12 td groups -> all (vt,site) in stores.tsv ===')
for td, n_exp in sorted(EXPECT.items()):
    aa = [p['r'] for p in per if p['r']['td'] == td]
    ss = bytd.get(td, [])
    emit('TD %08x aeq_n=%d expected_aeq_n=%d stores_n=%d' % (td, len(aa), n_exp, len(ss)))
    ok(len(aa) == n_exp, 'TD %08x aeq46 group size == %d' % (td, n_exp))
    emit('  aeq sites: ' + ', '.join('%08x' % r['site'] for r in aa))
    emit('  stores.tsv vt/site pairs:')
    for s in ss:
        emit('    vt=%s site=%s base=%s disp=%s owner=%s' %
             (s['vt'], s['site'], s['base'], s['disp'], s['owner']))

# ---- section 5: negative controls ----
emit('\n=== SECTION 5: negative controls ===')
edi_hits = sum(1 for p in per if p['edi_z0'])
rdata_hits = sum(1 for p in per if p['rdata_nonzero'])
rdata_z0_hits = sum(1 for p in per if p['rdata_z0'])
emit('N1 base=edi offset0 sibling sites=%d vs actual-base=%d' % (edi_hits, with0))
ok(edi_hits < with0, 'N1 edi control: hits smaller than actual base')
emit('N2 relaxed criterion imm in .rdata at nonzero disp (same base, any host store) sites=%d vs strict aligned-offset0=%d; offset0-and-rdata=%d'
     % (rdata_hits, with0, rdata_z0_hits))
ok(rdata_hits > 0 and rdata_z0_hits == with0,
   'N2 relaxed .rdata criterion finds additional non-offset0 stores, proving strict criterion is not tautological')
vg = collections.defaultdict(list)
for r in rows:
    vg[r['vt']].append(r)
n3_bad = []
for vt, rs in sorted(vg.items()):
    for x in range(len(rs)):
        for y in range(x + 1, len(rs)):
            if rs[x]['site'] != rs[y]['site'] and rs[x]['owner'] == rs[y]['owner']:
                n3_bad.append((vt, rs[x]['site'], rs[y]['site'], rs[x]['owner']))
emit('N3 same-vt distinct-site pairs with identical owner: %d %s' % (len(n3_bad), n3_bad[:5]))
ok(not n3_bad, 'N3 same vt / distinct sites live in distinct host functions')
emit('N3 per-vt owner multiplicity:')
for vt, rs in sorted(vg.items()):
    owners = collections.Counter(r['owner'] for r in rs)
    emit('  %08x sites=%d distinct_owners=%d max_owner_mult=%d' %
         (vt, len(rs), len(owners), max(owners.values())))

emit('\nex1_total_assertions %d' % len(A))
emit('ex1_failures %d' % F)
fout.close()
