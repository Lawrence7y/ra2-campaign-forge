"""R234 m3: full contingency of the 4616 literal symbol-vtable stores over
(base-kind, disp, COL+0x04) and a systematic search for the R233 triple
(3879 / 46 / 275) among natural subsets.  Read-only on stores.tsv."""
import collections, itertools, sys

rows = []
with open('m/stores.tsv') as f:
    next(f)
    for ln in f:
        p = ln.rstrip('\n').split('\t')
        site = int(p[0], 16); vt = int(p[1], 16); base = p[2]
        disp = None if p[3] == '' else int(p[3], 16)
        ow = int(p[4], 16); md = int(p[6]); td = int(p[7], 16); vfc = int(p[8])
        rows.append(dict(site=site, vt=vt, base=base, disp=disp, owner=ow, mdisp=md, td=td, vfc=vfc))
print('rows', len(rows))

def kind(r):
    if r['base'] in ('esp', 'ebp'):
        return 'stack'
    if r['disp'] is None:
        return 'absidx'
    return 'reg'

CT = collections.Counter((kind(r), r['disp'] == 0 if r['disp'] is not None else None,
                          (r['disp'] == r['mdisp']) if r['disp'] is not None else None,
                          r['mdisp'] == 0)
                         for r in rows)
print('\n== (kind, disp==0, disp==mdisp, mdisp==0) ==')
for k, n in sorted(CT.items(), key=lambda x: (str(x[0]))):
    print('  %-56s %d' % (str(k), n))

# candidate natural subsets
U = {}
U['all4616'] = rows
U['reg_all'] = [r for r in rows if kind(r) == 'reg']
U['reg_disp0'] = [r for r in rows if kind(r) == 'reg' and r['disp'] == 0]
U['reg_dispNZ'] = [r for r in rows if kind(r) == 'reg' and r['disp']]
U['reg_md0'] = [r for r in rows if kind(r) == 'reg' and r['mdisp'] == 0]
U['reg_mdNZ'] = [r for r in rows if kind(r) == 'reg' and r['mdisp'] != 0]
U['reg_disp0_md0'] = [r for r in rows if kind(r) == 'reg' and r['disp'] == 0 and r['mdisp'] == 0]
U['reg_disp0_mdNZ'] = [r for r in rows if kind(r) == 'reg' and r['disp'] == 0 and r['mdisp'] != 0]
U['reg_dispNZ_md0'] = [r for r in rows if kind(r) == 'reg' and r['disp'] and r['mdisp'] == 0]
U['reg_dispNZ_eq_md'] = [r for r in rows if kind(r) == 'reg' and r['disp'] and r['disp'] == r['mdisp']]
U['reg_dispNZ_ne_md'] = [r for r in rows if kind(r) == 'reg' and r['disp'] and r['disp'] != r['mdisp']]
U['stack_all'] = [r for r in rows if kind(r) == 'stack']
U['stack_disp0'] = [r for r in rows if kind(r) == 'stack' and r['disp'] == 0]
U['stack_md0'] = [r for r in rows if kind(r) == 'stack' and r['mdisp'] == 0]
U['stack_disp0_md0'] = [r for r in rows if kind(r) == 'stack' and r['disp'] == 0 and r['mdisp'] == 0]
U['stack_disp_eq_md'] = [r for r in rows if kind(r) == 'stack' and r['disp'] == r['mdisp']]
U['absidx'] = [r for r in rows if kind(r) == 'absidx']
print('\n== candidate subset sizes ==')
for k, v in U.items():
    print('  %-22s %d' % (k, len(v)))

# search sums of up to 3 disjoint natural buckets == 3879 / 46 / 275
names = sorted(U)
hits = []
for n in (1, 2, 3):
    for c in itertools.combinations(names, n):
        # disjointness check on membership sets
        ids = [set(id(r) for r in U[x]) for x in c]
        if sum(ids[0]) and any(ids[i] & ids[j] for i in range(len(ids)) for j in range(i + 1, len(ids))):
            continue
        s = sum(len(U[x]) for x in c)
        for target in (3879, 46, 275, 4200, 2656):
            if s == target:
                hits.append((target, c))
print('\n== subset-sum hits (disjoint, <=3 buckets) ==')
for t, c in sorted(set(hits)):
    print('  %d = %s' % (t, ' + '.join(c)))
