"""R236 m6: the vtable slots symbols.json does NOT register.

m5 gave: 1214 COL records, 1214 vtable slots (1:1 map), 954 TypeDescriptors, and
symbols.json registers exactly one vtable_va per TD => 260 slots unregistered.

For each unregistered slot report: address, class name, COL mdisp, runlen, and the number of
4-byte absolute literal references inside .text, plus the caller-ish info (is the site inside
a function, is the target a real function start per endmap VALUES).

Controls
  Y1 88/88 rank statement about col_va vs dword(vt-4) inside a TD's COL list
  Y2 literal-reference scanner also fires for registered slots (positive control)
  Y3 scanner returns 0 refs for an out-of-image address (negative control)
"""
import sys, json, collections, bisect
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib
D = lib.dword
BASE = lib.BASE
TEXT_P = lambda v: bool(v) and lib.sec_of(v) == '.text'

d = json.load(open(BASE + '/out/reverse/symbols.json'))
CL = d['classes']
I = lambda x: int(x, 16) if isinstance(x, str) else x
SEC = {n: (b, b + max(vs, rs)) for n, sva, vs, raw, rs, b in lib.SECS}

def col_at(p):
    if D(p) != 0:
        return None
    td = D(p + 0xc)
    if not td or lib.sec_of(td) not in ('.rdata', '.data'):
        return None
    nm = lib.cstr(td + 8, 200)
    if not nm or not nm.startswith(b'.?A'):
        return None
    chd = D(p + 0x10)
    if not chd or lib.sec_of(chd) not in ('.rdata', '.data'):
        return None
    num = D(chd + 8)
    if not num or not (1 <= num <= 64) or not D(chd + 0x0c):
        return None
    return dict(p=p, mdisp=D(p + 4), td=td, chd=chd, num=num, name=nm.decode('latin1'))

COLS = {}
for n in ('.rdata', '.data'):
    lo, hi = SEC[n]
    for p in range(lo + 0x18, hi - 0x18, 4):
        c = col_at(p)
        if c:
            COLS[p] = c
BYTD = collections.defaultdict(list)
for p, c in COLS.items():
    BYTD[c['td']].append(p)
for v in BYTD.values():
    v.sort()

VT_OF = {}
for n in ('.rdata', '.data'):
    lo, hi = SEC[n]
    for v in range(lo + 4, hi - 4, 4):
        c = D(v - 4)
        if c in COLS and TEXT_P(D(v)):
            VT_OF[c] = v

def runlen(v):
    n = 0
    while TEXT_P(D(v + 4 * n)):
        n += 1
    return n

REG = {I(c['vtable_va']): k for k, c in CL.items() if I(c.get('vtable_va'))}
REGC = {I(c['col_va']): k for k, c in CL.items() if c.get('col_va')}
allvt = sorted(VT_OF.values())
UNREG = [v for v in allvt if v not in REG]

res = []
def chk(t, c, det=''):
    res.append((t, bool(c), det))

print('COL=%d  vtables=%d  registered=%d  unregistered=%d'
      % (len(COLS), len(allvt), len(REG), len(UNREG)))
chk('Y0 unregistered vtable slots = 260', len(UNREG) == 260, 'n=%d' % len(UNREG))

TEXTBLOB = lib.bytes_at(lib.TEXT_VA0, lib.TEXT_VA1 - lib.TEXT_VA0)
def refs(v):
    pat = v.to_bytes(4, 'little')
    out, i = [], 0
    while True:
        j = TEXTBLOB.find(pat, i)
        if j < 0:
            return out
        out.append(lib.TEXT_VA0 + j)
        i = j + 1

pool_reg = [x for x in allvt if x in REG][::37]
npos = sum(1 for v in pool_reg if refs(v))
print('Y2 positive control: %d / %d sampled registered vtables have >=1 literal ref in .text'
      % (npos, len(pool_reg)))
chk('Y2 scanner fires for registered vtable images too', npos >= len(pool_reg) * 0.5, 'n=%d/%d' % (npos, len(pool_reg)))
neg = refs(0xdeadbeef)
print('Y3 negative control: refs(0xdeadbeef) = %d' % len(neg))
chk('Y3 scanner returns 0 for a non-image address', len(neg) == 0, 'n=%d' % len(neg))

# ---- Y1: rank statement for the 88 ----
mism = [(v, I(c['col_va']), D(v - 4), k) for k, c in CL.items()
        if I(c.get('vtable_va')) and c.get('col_va') and D(I(c['vtable_va']) - 4) != I(c['col_va'])
        for v in [I(c['vtable_va'])]]
lo_ok = hi_ok = 0
for v, cv, dm, k in mism:
    td = COLS[dm]['td'] if dm in COLS else None
    if td is None or td != COLS.get(cv, {}).get('td'):
        continue
    lst = BYTD[td]
    if lst.index(cv) == 0:
        lo_ok += 1
    if lst.index(dm) == len(lst) - 1:
        hi_ok += 1
print()
print('Y1 among the %d mismatches: col_va is the LOWEST-address COL of its TD: %d ; '
      'dword(vt-4) is the HIGHEST: %d' % (len(mism), lo_ok, hi_ok))
chk('Y1 symbol col_va is always the first (lowest-address) COL of its TD, dword(vt-4) the last',
    lo_ok == len(mism) and hi_ok == len(mism), 'lo=%d hi=%d n=%d' % (lo_ok, hi_ok, len(mism)))

# ---- unregistered slots detail ----
print()
print('== unregistered vtable slots (%d) ==' % len(UNREG))
print('%-10s %-40s %-7s %-6s %-5s %-5s' % ('vt', 'class', 'mdisp', 'runlen', 'refs', 'isfirst?true'))
em, _ = lib.load_endmap()
STARTS = sorted(set(em.values()))
SSET = set(STARTS)
rows = []
for v in UNREG:
    c = COLS[D(v - 4)]
    lst = BYTD[c['td']]
    r = refs(v)
    first = (c['p'] == lst[0])
    rows.append((v, c, runlen(v), len(r), first, r))
print()
print('unregistered slots by runlen:', dict(sorted(collections.Counter(x[2] for x in rows).items())))
print('unregistered slots with 0 literal refs : %d' % sum(1 for x in rows if x[3] == 0))
print('unregistered slots with >=1 literal ref: %d' % sum(1 for x in rows if x[3] > 0))
print('unregistered slots that are the FIRST COL of their TD: %d' % sum(1 for x in rows if x[4]))
print()
for v, c, rl, nr, first, rr in rows:
    print('%08x %-40s %-7d %-6d %-5d %s  refs=%s'
          % (v, c['name'][:40], c['mdisp'], rl, nr, 'FIRST' if first else '     ',
             ','.join('%08x' % x for x in rr[:6])))

# ---- aggregate: runlen distribution of the registered set for comparison ----
regrows = [(v, runlen(v)) for v in allvt if v in REG]
print()
print('control: registered slots runlen distribution:',
      dict(sorted(collections.Counter(r for _, r in regrows).items())))
print('control: unregistered mean runlen = %.2f ; registered mean runlen = %.2f'
      % (sum(x[2] for x in rows) / max(1, len(rows)),
         sum(r for _, r in regrows) / max(1, len(regrows))))

# ---- do unregistered slots' targets belong to real function starts? ----
tgt_real = 0
tgt_total = 0
for v, c, rl, nr, first, rr in rows:
    for i in range(rl):
        t = D(v + 4 * i)
        tgt_total += 1
        if t in SSET:
            tgt_real += 1
print()
print('unregistered slot targets: %d ; of them real instruction starts: %d (%.1f%%)'
      % (tgt_total, tgt_real, 100.0 * tgt_real / max(1, tgt_total)))

print()
nf = 0
for t, ok, det in res:
    print(('PASS  ' if ok else 'FAIL  ') + t + ('  [' + det + ']' if det else ''))
    nf += 0 if ok else 1
print('TOTAL %d assertions, %d FAIL' % (len(res), nf))

with open(BASE + '/_r236_r17/m/unreg_vt.tsv', 'w') as f:
    f.write('vt\tcol\tmdisp\trunlen\trefs\tfirst_of_td\tclass\n')
    for v, c, rl, nr, first, rr in rows:
        f.write('%08x\t%08x\t%d\t%d\t%d\t%d\t%s\n'
                % (v, c['p'], c['mdisp'], rl, nr, 1 if first else 0,
                   c['name'].replace('\t', ' ')))
print('wrote _r236_r17/m/unreg_vt.tsv')
