#!/usr/bin/env python3
"""R234-EX-C267 executor: static byte forensics for 267 embedded-member vtable writes.

Reuses _r232_r17/lib.py; streams instructions via lib.cfg/insn_at/stream_sites only.
Outputs all evidence in one pass to _r234_r17/e2/out.txt and prints key sections.
"""
import sys, csv, re, hashlib, pathlib, collections
BASE = pathlib.Path('/home/t628/projects/ra2-campaign-forge')
sys.path.insert(0, str(BASE / '_r232_r17'))
import lib

E2 = BASE / '_r234_r17/e2'
OUT = []
def emit(s=''):
    OUT.append(str(s))

def sha(p):
    return hashlib.sha256((BASE / p).read_bytes()).hexdigest()

def load(p):
    with open(BASE / p, newline='') as f:
        return list(csv.DictReader(f, delimiter='\t'))

def pdisp(s):
    s = s.strip()
    return int(s, 16) if s.lower().startswith('0x') else int(s, 10)

def hx(s):
    return f'0x{int(s,16):08x}'

C267 = load('_r234_r17/m/c267.tsv')
STORES = load('_r234_r17/m/stores.tsv')
KNOWN = set('0052abb8 0054e360 0058bf70 0058c070 0058c100 0058ce90 00599530 0059a3fc 005ac290 005d0070 00635f20 006370b0 00638a80 00665650 006be1c0 00710af0 00720960'.split())
REG6 = {'eax','ebx','ecx','edx','esi','edi'}
assert len(C267) == 267 and len(STORES) == 4616

# ---------- helpers ----------
def group(rows, key):
    d = collections.defaultdict(list)
    for r in rows:
        d[r[key]].append(r)
    return d

CO = group(C267, 'owner')
SO = group(STORES, 'owner')
C_SITES = {r['site'] for r in C267}

STORE_RE = re.compile(r'^mov\s+dword ptr \[(?P<reg>\w+)(?: \+ (?P<disp>0x[0-9a-f]+|\d+))?\], (?P<imm>0x[0-9a-f]+|\d+)$')
CALL_RE = re.compile(r'^0x[0-9a-f]+$')

def parse_store(op):
    m = STORE_RE.match(op.strip())
    if not m:
        return None
    d = m.group('disp')
    return (m.group('reg'), int(d, 0) if d else 0, int(m.group('imm'), 0))

def in_rdata(va):
    s = lib.sec_of(va)
    return s == '.rdata'

def cfg_trunc(entry, limit=4000):
    """lib.cfg instruction stream; also a ret-truncated prefix (single-basic-block end)."""
    ins = lib.cfg(entry, limit)
    k = next((j+1 for j,i in enumerate(ins) if i[2].lower().startswith('ret')), len(ins))
    return ins, ins[:k]

def qualifying(smaller=True):
    """Owners with no reg6-based vtable store at smaller/larger disp than the owner's min/max C disp."""
    out = set()
    for o, rs in CO.items():
        pivot = min(pdisp(r['disp']) for r in rs) if smaller else max(pdisp(r['disp']) for r in rs)
        for s in SO.get(o, []):
            if s['base'] not in REG6:
                continue
            d = pdisp(s['disp'])
            if (d < pivot) if smaller else (d > pivot):
                break
        else:
            out.add(o)
    return out

NOHOST = qualifying(True)
LARGER = qualifying(False)

A = 0
F = 0
def chk(name, cond, detail=''):
    global A, F
    A += 1
    ok = bool(cond)
    if not ok:
        F += 1
    emit(f'ASSERT {name} {"PASS" if ok else "FAIL"} {detail}')
    return ok

# ---------- provenance ----------
emit('=== INPUT PROVENANCE ===')
for p in ('_r234_r17/m/c267.tsv','_r234_r17/m/stores.tsv','_r232_r17/lib.py'):
    emit(f'{p} sha256={sha(p)} lines={(BASE/p).read_bytes().count(10)}')
emit(f'lib.endmap_ok={lib.endmap_ok()} EM_STARTS={len(lib.EM_STARTS)}')

# ---------- 1. distributions ----------
emit('\n=== 1. C267 BASE / DISP / MDISP ===')
bc = collections.Counter(r['base'] for r in C267)
emit('base_dist=' + ' '.join(f'{k}:{v}' for k,v in sorted(bc.items())))
dc = collections.Counter(pdisp(r['disp']) for r in C267)
emit(f'disp_dist_distinct={len(dc)} (full sorted table in section 4)')
emit('disp_table=' + ' '.join(f'{d}:{n}' for d,n in sorted(dc.items())))
nz = [r['site'] for r in C267 if r['mdisp'].strip() != '0']
emit(f'mdisp_all_zero={not nz} nonzero_count={len(nz)}')

# ---------- 2. owner grouping ----------
emit('\n=== 2. OWNER GROUPING ===')
emit(f'c267_sites={len(C267)} owners={len(CO)}')
b1 = sum(1 for rs in CO.values() if len(rs)==1)
b23 = sum(1 for rs in CO.values() if 2<=len(rs)<=3)
b4 = sum(1 for rs in CO.values() if len(rs)>=4)
emit(f'owner_site_count_buckets: 1={b1} 2-3={b23} >=4={b4} (sum={b1+b23+b4})')
emit('owner_site_count_hist=' + ' '.join(f'{k}:{v}' for k,v in sorted(collections.Counter(len(v) for v in CO.values()).items())))
emit('owners_with_ge4=' + ' '.join(f'{o}:{len(CO[o])}' for o in sorted(CO) if len(CO[o])>=4))

# ---------- 3. no-small-disp companion hosts ----------
emit('\n=== 3. HOSTS WITHOUT SMALLER-REG VTABLE STORE ===')
emit(f'derived_no_small_hosts={len(NOHOST)} equals_known={NOHOST==KNOWN}')
emit(f'known_count={len(KNOWN)} extra={sorted(NOHOST-KNOWN)} missing={sorted(KNOWN-NOHOST)}')
emit('hosts=' + ' '.join(sorted(KNOWN)))
for o in sorted(KNOWN):
    v = int(o,16)
    ins, front = cfg_trunc(v, 4000)
    crs, srs = CO.get(o,[]), SO.get(o,[])
    emit(f'\n--- HOST {o} entry={hx(o)} in_endmap={v in lib.EM_STARTS} cfg_n={len(ins)} ret_trunc_n={len(front)} c267_n={len(crs)} stores_n={len(srs)}')
    emit('C267 rows: ' + ' | '.join(f"{r['site']}:{r['vt']}:{r['base']}+{pdisp(r['disp'])}:td={r['td']}" for r in crs))
    emit('(a) first 20 instructions (lib.cfg, fmt):')
    for i in ins[:20]:
        emit('    ' + lib.fmt(i))
    emit('(b1) all dword ptr [reg+disp], imm32 in full lib.cfg stream (count=%d):' % sum(1 for i in ins if parse_store(i[3])))
    for i in ins:
        g = parse_store(i[3])
        if g:
            emit('    ' + lib.fmt(i) + f'  parsed={g}')
    emit('(b2) all dword ptr [reg+disp], imm32 in ret-truncated prefix (count=%d):' % sum(1 for i in front if parse_store(i[3])))
    for i in front:
        g = parse_store(i[3])
        if g:
            emit('    ' + lib.fmt(i) + f'  parsed={g}')
    # (c) E8 call whose preceding instruction is push imm32 landing in .rdata
    hits_all, hits_front = [], []
    for label, stream, sink in (('cfg',ins,hits_all),('ret',front,hits_front)):
        for j,i in enumerate(stream):
            if i[1] != 5 or lib.bytes_at(i[0],1) != b'\xe8' or not CALL_RE.match(i[3].strip()):
                continue
            prev = stream[j-1] if j else None
            if prev is None or not prev[2].startswith('push'):
                continue
            toks = [t for t in prev[3].replace(',',' ').split()]
            for t in toks:
                if t.startswith('0x'):
                    val = int(t,16)
                    if in_rdata(val):
                        sink.append((lib.fmt(i), lib.fmt(prev), hx(val)))
                        break
    emit(f'(c) E8 call preceded by push <imm32 in .rdata>: cfg={len(hits_all)} ret_trunc={len(hits_front)}')
    for call,push,val in hits_all[:12]:
        emit(f'    CALL {call} | PREV {push} | .rdata={val}')
    if not hits_all:
        emit('    (none)')

# ---------- 4. disp value -> vt count ----------
emit('\n=== 4. DISP VALUE -> VT COUNT ===')
emit(f'distinct_disp_values={len(dc)} total_rows={sum(dc.values())}')
for d,n in sorted(dc.items()):
    vts = sorted({r['vt'] for r in C267 if pdisp(r['disp'])==d})
    emit(f'disp={d:<6d} vt_count={n:<3d} distinct_vt={len(vts)} vts=' + ','.join(vts))

# ---------- 5. negative controls ----------
emit('\n=== 5. NEGATIVE CONTROLS ===')
chk('N1_larger_disp_changes_no_small_hosts', LARGER != KNOWN and LARGER != NOHOST,
    f'larger_n={len(LARGER)} larger_eq_known={LARGER==KNOWN} larger_sample={sorted(LARGER)[:20]}')
tot_c = sum(len(CO[o]) for o in KNOWN)
tot_sr6 = sum(1 for o in KNOWN for r in SO.get(o,[]) if r['base'] in REG6)
chk('N2_known_store_count_equals_C_site_count_reg6', tot_sr6 == tot_c,
    f'reg6_stores={tot_sr6} C_sites={tot_c} all_stores={sum(len(SO[o]) for o in KNOWN)}')
# N3: deterministic 3 hosts (min, median, max by int value), dump the earliest dword-PTR store
# that is itself the C site (any source operand: imm32 or register). Cross-check base+disp+vt bytes.
SITE_STORE_RE = re.compile(r'^dword ptr \[(?P<reg>\w+)(?: \+ (?P<disp>0x[0-9a-f]+|\d+))?\], (?P<src>.+)$')
picks = sorted(KNOWN, key=lambda x:int(x,16))[::max(1,len(KNOWN)//3)][:3]
if len(picks) < 3:
    picks = sorted(KNOWN, key=lambda x:int(x,16))[:3]
emit('N3_picks=' + ' '.join(picks))
best_total = 0
for o in picks:
    ins, front = cfg_trunc(int(o,16), 4000)
    crows = CO.get(o,[])
    cdisp = min(pdisp(r['disp']) for r in crows)
    for label, stream in (('cfg',ins),('ret',front)):
        found = None
        for i in stream:
            if i[0] not in {int(r['site'],16) for r in crows}:
                continue
            m = SITE_STORE_RE.match(i[3].strip())
            if not m:
                continue
            d = m.group('disp')
            g = (m.group('reg'), int(d,0) if d else 0, m.group('src').strip())
            found = (i, g)
            break
        if found is None:
            emit(f'N3 {o} {label} first_C_site_dword_store=None C_disp={cdisp} match=False')
            continue
        i,g = found
        expect = [r for r in crows if int(r['site'],16)==i[0]]
        exp = expect[0] if expect else None
        ok = (exp is not None and g[0]==exp['base'] and g[1]==pdisp(exp['disp']))
        if ok:
            best_total += 1
        # byte-level vt anchor: first 4 bytes of displacement-immediate store
        vtmatch = None
        if g[2].startswith('0x'):
            vb = lib.bytes_at(int(g[2],16),4).hex()
            vtmatch = (g[2], vb, exp['vt'] if exp else None, vb==bytes.fromhex(exp['vt'])[::-1].hex() if exp else False)
        emit(f'N3 {o} {label} site={i[0]:08x} insn="{lib.fmt(i)}" parsed={g} expect={(exp["base"],pdisp(exp["disp"]),exp["vt"],exp["td"]) if exp else None} match={ok} vt_bytes={vtmatch}')
chk('N3_three_hosts_first_store_matches_tsv', best_total >= 6, f'matches={best_total}/6 (3 hosts x 2 readings)')

emit('C267_sites_all_in_stores=' + str(C_SITES <= {r['site'] for r in STORES}))
chk('C267_sites_subset_of_stores', C_SITES <= {r['site'] for r in STORES})

emit(f'\nex2_total_assertions={A}')
emit(f'ex2_failures={F}')
text = '\n'.join(OUT) + '\n'
(E2/'out.txt').write_text(text, encoding='utf-8')
print(text)
