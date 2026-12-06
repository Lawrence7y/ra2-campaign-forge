#!/usr/bin/env python3
# R280-B: COL mdisp vs CHD/BCD mdisp containment survey (pure static).
# Reads _r279/common.py (raw-backed safe reader). No disassembly, no detail=True.
import sys, os, struct, random, collections, hashlib

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '_r279'))
import common

B = common.B
TIVFT = common.TIVFT
SECS = common.SECS
TEXT_LO, TEXT_HI = 0x401000, 0x7e038d   # .text virtual extent (card definition)


def dw(va):
    return common.dw(va)


def sdw(va):
    v = dw(va)
    return None if v is None else (v - 0x100000000 if v & 0x80000000 else v)


def cstr(va, maxlen=256):
    nm, o = common.sec_of(va)
    if o is None:
        return None
    buf = B[o:min(o + maxlen, len(B))]
    z = buf.find(b'\0')
    if z <= 0:
        return None
    s = buf[:z]
    if s[0:1] != b'.':
        return None
    if any(c < 0x20 or c > 0x7e for c in s):
        return None
    return s.decode('ascii')


_td_cache = {}


def td_info(td):
    if td in _td_cache:
        return _td_cache[td]
    r = None
    if dw(td) == TIVFT:
        name = cstr(td + 8)
        if name:
            r = name
    _td_cache[td] = r
    return r


def iter_dwords():
    """Stream (va, u32) over every raw-backed dword-aligned slot in the image."""
    for nm, base, vsz, raw, rsz in SECS:
        n = rsz // 4
        if n <= 0:
            continue
        view = memoryview(B)[raw:raw + 4 * n]
        for i, (v,) in enumerate(struct.iter_unpack('<I', view)):
            yield base + 4 * i, v


# ---------- pass 1: COL candidates ----------
cols = []                      # list of dicts
colset = set()
for va, v in iter_dwords():
    if v != 0:
        continue
    td = dw(va + 0xc)
    name = td_info(td) if td is not None else None
    if not name:
        continue
    c = dict(va=va, sig=v, cd=sdw(va + 8), mdisp=sdw(va + 4),
             td=td, tname=name, chd=dw(va + 0x10))
    cols.append(c)
    colset.add(va)

cols.sort(key=lambda c: c['va'])
uniq_tds = sorted({c['td'] for c in cols})

# ---------- pass 2: vtable headers (dw(va-4) == COL address) ----------
vts = []                       # (va, colva, slots, first_slot)
for va, v in iter_dwords():
    # per card: a vtable header is at va when dw(va-4) is a COL address;
    # the slot array starts at va.  Equivalently dw(pos)==COLaddr and va=pos+4.
    if v not in colset:
        continue
    s = va + 4
    first = dw(s)
    if first is None or not (TEXT_LO <= first <= TEXT_HI):
        continue
    n = 0
    q = s
    while True:
        x = dw(q)
        if x is None or not (TEXT_LO <= x <= TEXT_HI):
            break
        n += 1
        q += 4
        if n > 8192:
            break
    vts.append(dict(va=s, col=v, slots=n, first=first))
vts.sort(key=lambda t: t['va'])
vt_colset = {t['col'] for t in vts}

# ---------- CHD / BCD parsing ----------
_chd_cache = {}


def chd_info(chd):
    if chd in _chd_cache:
        return _chd_cache[chd]
    r = dict(ok=False, chd=chd)
    if dw(chd) == 0:
        attr, nb, pa = dw(chd + 4), dw(chd + 8), dw(chd + 0xc)
        r.update(attr=attr, nb=nb, pa=pa)
        if nb is not None and 1 <= nb <= 512 and pa is not None:
            entries = []
            bad = 0
            for i in range(nb):
                bp = dw(pa + 4 * i)
                if bp is None:
                    bad += 1
                    continue
                tdp = dw(bp)
                tn = td_info(tdp) if tdp is not None else None
                entries.append(dict(va=bp, td=tdp, tname=tn or '?',
                                    nc=sdw(bp + 4), mdisp=sdw(bp + 8),
                                    pdisp=sdw(bp + 0xc), vdisp=sdw(bp + 0x10)))
            r.update(ok=(bad == 0), entries=entries, bad=bad)
    _chd_cache[chd] = r
    return r


groups = collections.defaultdict(list)
for c in cols:
    groups[c['chd']].append(c)

ginfo = []                     # per valid CHD group
invalid_groups = []
for chd, cl in sorted(groups.items(), key=lambda kv: (kv[0] is None, kv[0] or 0)):
    ci = chd_info(chd)
    if not ci['ok']:
        invalid_groups.append((chd, len(cl), ci))
        continue
    colset_g = sorted({c['mdisp'] for c in cl})
    bcdset_g = sorted({e['mdisp'] for e in ci['entries']})
    ginfo.append(dict(chd=chd, cols=cl, ci=ci, colset=colset_g,
                      bcdset=bcdset_g, diff=sorted(set(colset_g) - set(bcdset_g)),
                      tds=sorted({c['td'] for c in cl})))

viol = [g for g in ginfo if g['diff']]
okg = [g for g in ginfo if not g['diff']]

# CHD <-> td correspondence
chd_multi_td = [g for g in ginfo if len(g['tds']) > 1]
td_to_chds = collections.defaultdict(set)
for g in ginfo:
    for t in g['tds']:
        td_to_chds[t].add(g['chd'])
td_multi_chd = {t: v for t, v in td_to_chds.items() if len(v) > 1}
# most-derived td = BCD[0].td (MSVC convention), compare with COL td names
bcd0_td_match = 0
bcd0_td_mismatch = []
for g in ginfo:
    e0 = g['ci']['entries'][0]
    c0 = g['cols'][0]
    if e0['td'] == c0['td']:
        bcd0_td_match += 1
    else:
        bcd0_td_mismatch.append((g['chd'], c0['tname'], e0['tname']))

# ---------- control: random BCD set substitution ----------
bcd_sets = [frozenset(g['bcdset']) for g in ginfo]
N = len(ginfo)
rnd = random.Random(20261117)
control_runs = []
for rep in range(50):
    cnt = 0
    for i, g in enumerate(ginfo):
        j = rnd.randrange(N - 1)
        if j >= i:
            j += 1                       # uniform over all j != i
        if set(g['colset']) <= bcd_sets[j]:
            cnt += 1
    control_runs.append(cnt)
# exact pairwise expectation (i != j), using index-based iteration
pair_hit = pair_tot = 0
for i, g in enumerate(ginfo):
    cs = set(g['colset'])
    for j in range(N):
        if i == j:
            continue
        pair_tot += 1
        if cs <= bcd_sets[j]:
            pair_hit += 1

# ---------- BCD pdisp / vdisp statistics ----------
all_entries = [e for g in ginfo for e in g['ci']['entries']]
pdisp_ne = [e for e in all_entries if e['pdisp'] is not None and e['pdisp'] != -1]
vdisp_ne = [e for e in all_entries if e['vdisp'] is not None and e['vdisp'] != 0]
viol_chds = {g['chd'] for g in viol}
pdisp_ne_viol = sum(1 for g in ginfo if g['chd'] in viol_chds for e in g['ci']['entries']
                    if e['pdisp'] is not None and e['pdisp'] != -1)
vdisp_ne_viol = sum(1 for g in ginfo if g['chd'] in viol_chds for e in g['ci']['entries']
                    if e['vdisp'] is not None and e['vdisp'] != 0)
pdisp_chds = {g['chd'] for g in ginfo for e in g['ci']['entries']
              if e['pdisp'] is not None and e['pdisp'] != -1}
vdisp_chds = {g['chd'] for g in ginfo for e in g['ci']['entries']
              if e['vdisp'] is not None and e['vdisp'] != 0}

# ---------- mdisp histogram (COL side, by COL occurrence) ----------
hist = collections.Counter(c['mdisp'] for c in cols)
hist_groups = collections.Counter()
for g in ginfo:
    for v in set(g['colset']):
        hist_groups[v] += 1
extreme = sorted(v for v in hist if v is not None and v > 1000)

# ---------- emit ----------
L = []
A = L.append
A('R280-B: COL mdisp vs CHD/BCD mdisp containment survey')
A('binary=%s  sha256=%s' % (common.IMG, hashlib.sha256(B).hexdigest()))
A('')
A('=== 1. Global counts ===')
A('COL total = %d ; vtable total = %d ; COLs acting as vtable headers = %d ; unique td (by address) = %d'
  % (len(cols), len(vts), len(vt_colset), len(uniq_tds)))
A('CHD groups = %d (valid) ; groups with invalid/unparseable CHD = %d (COLs in them = %d)'
  % (N, len(invalid_groups), sum(x[1] for x in invalid_groups)))
A('NOTE: 2 COLs with CHD=0 belong to MSVC exception classes; their mdisp field is a')
A('       64-bit PMD low word (value 0x80f048/0x80f088 is a VA, not an offset) with cdOffset=0,')
A('       so they are excluded from the CHD-group containment test (no class hierarchy).')
for chd, n, ci in invalid_groups[:20]:
    A('  invalid CHD %s COLs=%d detail=%s' % (hex(chd) if chd is not None else 'None', n,
      {k: v for k, v in ci.items() if k in ('sig', 'attr', 'nb', 'pa', 'bad')}))
A('')
A('=== 2. CHD <-> td correspondence ===')
A('groups whose COLs all share one td = %d / %d ; groups with >1 distinct COL td = %d'
  % (N - len(chd_multi_td), N, len(chd_multi_td)))
A('distinct tds seen as COL owner = %d ; tds mapped to >1 CHD = %d'
  % (len(td_to_chds), len(td_multi_chd)))
A('CHD whose BCD[0].td == COL td = %d / %d ; mismatches = %d'
  % (bcd0_td_match, N, len(bcd0_td_mismatch)))
for chd, cname, bname in bcd0_td_mismatch[:20]:
    A('  CHD %s COL=%s BCD0=%s' % (hex(chd), cname, bname))
A('')
A('=== 3. Containment summary ===')
A('total groups = %d ; subset holds = %d ; violations = %d' % (N, len(okg), len(viol)))
A('violation group list (class, CHD, COL set, BCD set, difference):')
for g in viol:
    cname = g['cols'][0]['tname']
    A('  %-40s CHD=%s COL=%s BCD=%s DIFF=%s'
      % (cname, hex(g['chd']), g['colset'], g['bcdset'], g['diff']))
A('')
A('=== 4. Control (random BCD-set substitution) ===')
A('random seed=20261117, 50 repetitions, each group gets another group\'s BCD set')
A('subset-holding groups per run: min=%d max=%d mean=%.2f ; runs=%s'
  % (min(control_runs), max(control_runs), sum(control_runs) / len(control_runs), control_runs))
A('exact pairwise baseline (all ordered pairs i!=j): %d/%d = %.4f'
  % (pair_hit, pair_tot, pair_hit / pair_tot if pair_tot else 0))
A('')
A('=== 5. pdisp / vdisp ===')
A('BCD entries total = %d ; pdisp != -1 = %d (in %d CHDs) ; vdisp != 0 = %d (in %d CHDs)'
  % (len(all_entries), len(pdisp_ne), len(pdisp_chds), len(vdisp_ne), len(vdisp_chds)))
A('pdisp != -1 inside violating groups = %d/%d ; vdisp != 0 inside violating groups = %d/%d'
  % (pdisp_ne_viol, len(pdisp_ne), vdisp_ne_viol, len(vdisp_ne)))
A('CHDs with virtual-base entries: %d total, %d of them violating groups'
  % (len(pdisp_chds | vdisp_chds), len((pdisp_chds | vdisp_chds) & viol_chds)))
A('sample virtual-base BCD entries (first 40):')
for e in (pdisp_ne + vdisp_ne)[:40]:
    A('  %-32s CHD? mdisp=%s pdisp=%s vdisp=%s bcd=%s'
      % (e['tname'], e['mdisp'], e['pdisp'], e['vdisp'], hex(e['va'])))
A('')
A('=== 6. COL mdisp histogram ===')
A('distinct COL mdisp values = %d (COL occurrences=%d, groups with value=%d)'
  % (len(hist), sum(hist.values()), sum(hist_groups.values())))
for v, n in sorted(hist.items(), key=lambda kv: (kv[0] is None, kv[0])):
    A('  mdisp=%s : COLs=%d groups=%d' % (v, n, hist_groups.get(v, 0)))
A('mdisp > 1000 values: %s' % extreme)
for v in extreme:
    owners = sorted({c['tname'] for c in cols if c['mdisp'] == v})
    chds = sorted({c['chd'] for c in cols if c['mdisp'] == v if c['chd'] is not None})
    A('  mdisp=%d COLs=%d classes=%s CHDs=%s'
      % (v, hist[v], owners, [hex(x) for x in chds][:40]))
A('')
A('=== 7. Conclusion ===')
if not viol:
    A('containment holds for all %d groups.' % N)
else:
    A('containment FAILS in %d/%d groups; see list above.' % (len(viol), N))
    A('cause analysis: %d violation groups contain pdisp!=-1 entries, %d contain vdisp!=0 entries;'
      % (sum(1 for g in viol if any(e['pdisp'] != -1 for e in g['ci']['entries'])),
         sum(1 for g in viol if any(e['vdisp'] != 0 for e in g['ci']['entries']))))
    A('               %d violation groups are pure non-virtual multiple-inheritance (all pdisp=-1, vdisp=0).'
      % sum(1 for g in viol if all(e['pdisp'] == -1 and e['vdisp'] == 0 for e in g['ci']['entries'])))

out = '\n'.join(L) + '\n'
with open('_r280/cardB.txt', 'w', encoding='utf-8') as f:
    f.write(out)
print(out)
