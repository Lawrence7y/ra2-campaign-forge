#!/usr/bin/env python3
"""R248-E1: one-shot host attribution for B-group vfptr stores."""
import sys, json, time, bisect, random, statistics, collections, resource, os
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r232_r17')
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
import lib
import m1_common as C

BASE = '/home/t628/projects/ra2-campaign-forge'
ST = json.load(open(BASE + '/_r245_r17/m/stores.json'))
STORES = ST['stores']
OUT = BASE + '/_r248_r17/e1/embed.json'
TIM = {}
random.seed(20261117)

def tick(k, t0):
    TIM[k] = round(time.time() - t0, 4)
    print('TIME', k, TIM[k], flush=True)

# ---------------------------------------------------------------- S1
t0 = time.time()
V0, V1 = lib.TEXT_VA0, lib.TEXT_VA1
bs = lib.bytes_at(V0, lib.TEXT[4])
CH = 64 * 1024
nins = 0
bnd = set([V0])
for off in range(0, len(bs), CH):
    chunk = bs[off:off + CH]
    cva = V0 + off
    for a, sz, mn, op in lib.md.disasm_lite(chunk, cva):
        nins += 1
        if mn not in ('call', 'jmp'):
            continue
        o = op.strip()
        if not o.startswith('0x'):
            continue
        try:
            t = int(o, 16)
        except ValueError:
            continue
        if V0 <= t < V1:
            bnd.add(t)
    del chunk
del bs
B = sorted(bnd)
tick('S1', t0)
print('S1 insns', nins, 'boundaries', len(B), flush=True)

# ---------------------------------------------------------------- S2
t0 = time.time()
Bc = [x for x in STORES if x[4] == 0 and x[2] != 0]
Ag = [x for x in STORES if x[4] == 4 and x[2] == 0]
print('S2 total_stores', len(STORES), 'ninst_meta', ST['ninst'],
      'B_count', len(Bc), 'B_delta_from_168', len(Bc) - 168,
      'A_count', len(Ag), 'A_delta_from_39', len(Ag) - 39, flush=True)
tick('S2', t0)

# ---------------------------------------------------------------- S3
t0 = time.time()
func_of = {}
for x in Bc:
    site = x[0]
    i = bisect.bisect_right(B, site) - 1
    func_of[site] = B[i]
fset = sorted(set(func_of.values()))
print('S3 sites', len(Bc), 'funcs', len(fset), flush=True)
tick('S3', t0)

# ---------------------------------------------------------------- S4
t0 = time.time()
SITESET = set(x[0] for x in STORES)
BY_FUNC = collections.defaultdict(list)
SITE2ST = {}
for x in STORES:
    BY_FUNC[bisect.bisect_right(B, x[0]) - 1].append(x)
    SITE2ST[x[0]] = x

def recs_for_host(host_td):
    p = C.P.get(host_td)
    return p['recs'] if p else []

def mem_metrics(disp, host_td, member_td):
    rs = recs_for_host(host_td)
    hit = [r for r in rs if r['mdisp'] == disp]
    return dict(M1=bool(hit), M2=any(r['ptd'] == member_td for r in hit), nunique=len(hit))

# host candidates keyed by function and register: (site, disp0, host_td, col_mdisp)
HOSTS = collections.defaultdict(list)
LEAS = collections.defaultdict(list)
skip = []
per_func = {}
for fva in fset:
    i = bisect.bisect_right(B, fva)
    end = B[i] if i < len(B) else V1
    if end - fva > 300 * 1024:
        skip.append([fva, end - fva])
        continue
    blob = lib.bytes_at(fva, end - fva)
    for a, sz, mn, op in lib.md.disasm_lite(blob, fva):
        if a in SITESET:
            x = SITE2ST[a]
            HOSTS[(fva, x[1])].append(dict(site=a, disp=x[2], td=x[3],
                                           col_mdisp=x[4]))
        if mn == 'lea' and '[' in op and ']' in op:
            dst = op.split(',', 1)[0].strip().lower()
            inner = op[op.index('[') + 1:op.index(']')].strip()
            for sign in (' + ', ' - '):
                if sign in inner:
                    base, k = inner.split(sign, 1)
                    try:
                        kv = int(k, 16) * (1 if sign == ' + ' else -1)
                    except ValueError:
                        continue
                    break
            else:
                base, kv = inner, 0
            base = base.strip().lower()
            if base in ('eax','ebx','ecx','edx','esi','edi','ebp','esp') and dst in ('eax','ebx','ecx','edx','esi','edi','ebp','esp'):
                LEAS[(fva, base)].append(dict(site=a, dst=dst, k=kv))
    del blob

H_FAIL = collections.Counter()
DETAIL = []
for x in Bc:
    site, reg, disp, mtd, _ = x
    fva = func_of[site]
    d = dict(site=site, func=fva, reg=reg, disp=disp, member_td=mtd,
             member_name=C.nm(mtd))
    if fva in [s[0] for s in skip]:
        d['H'] = False; d['H_fail'] = 'func_skipped_over_300KB'
        DETAIL.append(d); H_FAIL['func_skipped_over_300KB'] += 1
        continue
    z = [h for h in HOSTS.get((fva, reg), []) if h['disp'] == 0]
    if not z:
        any_zero = any(h['disp'] == 0 for h in HOSTS.get((fva, reg), [])) or \
                   any(h['disp'] == 0 for (ff, rr), hs in HOSTS.items() if ff == fva for h in hs)
        any_zero_same = any(h['disp'] == 0 for h in HOSTS.get((fva, reg), []))
        same_reg_any = any(h['disp'] != 0 for h in HOSTS.get((fva, reg), []))
        if any_zero_same:
            d['H'] = False; d['H_fail'] = 'zero_disp_same_reg_but_no_valid_C'
        elif any_zero:
            d['H'] = False; d['H_fail'] = 'zero_disp_exists_but_diff_reg'
        else:
            d['H'] = False; d['H_fail'] = 'no_zero_disp_in_func'
        H_FAIL[d['H_fail']] += 1
        DETAIL.append(d)
        continue
    z0 = [h for h in z if h['col_mdisp'] == 0]
    if not z0:
        d['H'] = False; d['H_fail'] = 'zero_disp_same_reg_but_col_mdisp_nonzero'
        H_FAIL[d['H_fail']] += 1
        DETAIL.append(d)
        continue
    hs = z0[0]
    d['H'] = True
    d['host_td'] = hs['td']; d['host_name'] = C.nm(hs['td'])
    d['host_site'] = hs['site']; d['host_col_mdisp'] = hs['col_mdisp']
    mm = mem_metrics(disp, hs['td'], mtd)
    d.update(mm)
    ls = LEAS.get((fva, reg), [])
    d['L_count'] = len(ls)
    d['L_ks'] = sorted(set(l['k'] for l in ls))[:16]
    d['L_kplus'] = sorted(set(l['k'] + disp for l in ls))[:16]
    DETAIL.append(d)

H_ok = [d for d in DETAIL if d.get('H')]
H_no = [d for d in DETAIL if not d.get('H')]
m1 = sum(1 for d in H_ok if d['M1'])
m2 = sum(1 for d in H_ok if d['M2'])
print('S4 funcs_total', len(fset), 'funcs_skipped', len(skip),
      'H_ok', len(H_ok), 'H_fail', len(H_no), 'H_fail_breakdown', dict(H_FAIL),
      'M1_hits', m1, 'M2_hits', m2, 'M1_rate', (m1 / len(H_ok) if H_ok else None), flush=True)
tick('S4', t0)

# ---------------------------------------------------------------- S5
t0 = time.time()
# C1 permutation of disp values within candidate set
rng = random.Random(20261117)
disps = [x[2] for x in Bc]
N = 10000
rates = []
for _ in range(N):
    shuffled = disps[:]
    rng.shuffle(shuffled)
    c = 0
    for d, sd in zip(DETAIL, shuffled):
        if d.get('H'):
            rs = recs_for_host(d['host_td'])
            if any(r['mdisp'] == sd for r in rs):
                c += 1
    rates.append(c / len(H_ok) if H_ok else 0.0)
r_perm = dict(trials=N, min=min(rates), median=statistics.median(rates), max=max(rates),
              real_M1_rate=(m1 / len(H_ok) if H_ok else None))
print('C1', r_perm, flush=True)
# C2 random host with same record-count bucket
buckets = collections.defaultdict(list)
for td, p in C.P.items():
    buckets[p['num']].append(td)
rng2 = random.Random(20261118)
c2hit = 0
c2noswap = 0
for d in H_ok:
    nb = buckets.get(len(recs_for_host(d['host_td'])), [])
    alts = [td for td in nb if td != d['host_td']]
    if not alts:
        c2noswap += 1
        c2hit += 1 if d['M1'] else 0
    else:
        alt = rng2.choice(alts)
        if any(r['mdisp'] == d['disp'] for r in recs_for_host(alt)):
            c2hit += 1
r_c2 = dict(H_count=len(H_ok), M1_hits=c2hit, rate=(c2hit / len(H_ok) if H_ok else None),
            no_alt_fallback=c2noswap)
print('C2', r_c2, flush=True)
uniq = sum(1 for d in H_ok if d['M1'] and d['nunique'] == 1)
r_c3 = dict(M1_hits=m1, unique_record_hits=uniq,
            unique_ratio=(uniq / m1 if m1 else None))
print('C3', r_c3, flush=True)
tick('S5', t0)

# ---------------------------------------------------------------- S6 P1/P2
t0 = time.time()
# P1: A-group run through the same H pipeline
p1H = 0
p1detail = []
for x in Ag:
    site, reg, disp, mtd, _ = x
    fva = bisect.bisect_right(B, site) - 1
    z0 = [h for h in HOSTS.get((fva, reg), []) if h['disp'] == 0 and h['col_mdisp'] == 0]
    if z0:
        p1H += 1
        p1detail.append([site, z0[0]['td'], z0[0]['site']])
p1 = dict(group_size=len(Ag), H_hits=p1H, PASS=bool(p1H > 0))
print('P1', p1, 'PASS' if p1['PASS'] else 'FAIL', flush=True)
# P2: disp+4 on H-ok candidates
p2new = 0
for d in H_ok:
    if any(r['mdisp'] == d['disp'] + 4 for r in recs_for_host(d['host_td'])):
        p2new += 1
p2 = dict(before_hits=m1, after_hits=p2new,
          before_rate=(m1 / len(H_ok) if H_ok else None),
          after_rate=(p2new / len(H_ok) if H_ok else None),
          PASS=bool(p2new != m1))
print('P2', p2, 'PASS' if p2['PASS'] else 'FAIL', flush=True)
tick('S6', t0)

# ---------------------------------------------------------------- output
result = dict(
    meta=dict(card='r248_e1_embed', seed=20261117,
              stores_ninst=ST['ninst'], stores_actual=len(STORES),
              text_va0=V0, text_va1=V1, text_size=lib.TEXT[4],
              peak_rss_kb=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
              timings_sec=TIM, total_sec=round(sum(TIM.values()), 4)),
    S1=dict(nins=nins, nboundaries=len(B), first_boundary=B[0], last_boundary=B[-1],
            chunk_bytes=CH, method='disasm_lite detail=False'),
    S2=dict(B_count=len(Bc), delta_from_168=len(Bc)-168, A_count=len(Ag),
            delta_from_39=len(Ag)-39),
    S3=dict(sites=len(Bc), funcs=len(fset)),
    S4=dict(funcs_total=len(fset), funcs_skipped_count=len(skip),
            funcs_skipped=skip[:32], H_ok=len(H_ok), H_fail=len(H_no),
            H_fail_breakdown=dict(H_FAIL), M1_hits=m1, M2_hits=m2,
            M1_rate=(m1/len(H_ok) if H_ok else None),
            M2_rate=(m2/len(H_ok) if H_ok else None),
            detail=DETAIL),
    S5=dict(C1_permutation=r_perm, C2_random_host=r_c2, C3_uniqueness=r_c3),
    S6=dict(P1=p1, P2=p2, P1_examples=p1detail[:8]),
)
json.dump(result, open(OUT, 'w'), indent=1)
print('WROTE', OUT, os.path.getsize(OUT), 'bytes', flush=True)
print('PEAK_RSS_KB', resource.getrusage(resource.RUSAGE_SELF).ru_maxrss, flush=True)
print('TOTAL_SEC', result['meta']['total_sec'], flush=True)
