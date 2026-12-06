#!/usr/bin/env python3
# R278-A-SINGLETON cardA: absolute-operand census for static SidebarClass singleton 0x87f7e8.
# Single streaming pass over _r281_lead/insn.tsv; no full-.text detail disassembly.
import re
import sys
import hashlib
import collections

sys.path.insert(0, '_r279')
from n_util import rd, u32, u8, txt, sec_of, MD  # noqa: F401  (shared library per card)

TSV = '_r281_lead/insn.tsv'
BASE = 0x87f7e8
END = BASE + 0x5394          # 0x884b7c
REC0 = 0x1544
STRIDE = 0xf94
NREC = 4
EXPECT_LINES = 1392706
TEXT_LO, TEXT_HI = 0x401000, 0x7e038d

OUT = []


def emit(s=''):
    OUT.append(str(s))


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def mkpat(hexaddr):
    return re.compile(r'(?<![0-9a-fA-FxX])0[xX]' + hexaddr[2:].lstrip('0').lower() +
                      r'(?![0-9a-fA-F])', re.I)


# Addresses render as 0x87f7e8 (6 hex digits); match any 1..8 digit token and
# filter by numeric value. Lookbehind excludes x/X so the 0x prefix itself passes.
pat_t1 = re.compile(r'(?<![0-9a-fA-FxX])0[xX]([0-9a-fA-F]{1,8})(?![0-9a-fA-F])')
CTRL_NAMES = ['0x87f7e8', '0x881ce0', '0x883c08', '0x884c00', '0x87f7e4', '0x87f7ec']
# Nearby bases to test whether 0x87f7ec belongs to a distinct adjacent object.
OWNER_CANDIDATES = ['0x87f7d8', '0x87f7dc', '0x87f7e0', '0x87f7e4', '0x87f7ec', '0x87f7f0', '0x87f7f4', '0x87f7f8']
pats_ctrl = {a: mkpat(a) for a in CTRL_NAMES}
pats_owner = {a: mkpat(a) for a in OWNER_CANDIDATES}
owner_hits = {a: [] for a in OWNER_CANDIDATES}
T4_OFFS = [0x5388, 0x539c, 0x53a5]
t4_abs = {o: BASE + o for o in T4_OFFS}
pats_t4 = {o: mkpat('0x%x' % t4_abs[o]) for o in T4_OFFS}

sites = []                       # (off, addr, bytes, mnemonic, operand, abs)
offset_counts = collections.Counter()
pos_sites = []                   # (addr, bytes, mnemonic, operand)
neg_sites = {a: [] for a in CTRL_NAMES if a != '0x87f7e8'}
mnem_raw = collections.Counter()
mnem_cat = collections.Counter()
t4_sites = {o: [] for o in T4_OFFS}
lines = 0
bad_addr = 0

with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
    for line in f:
        lines += 1
        low = line.lower()
        if '0x8' not in low:      # every target token begins with 0x8
            continue
        parts = line.rstrip('\n').split('\t', 3)
        if len(parts) < 4:
            continue
        a_s, b, m, op = parts
        try:
            addr = int(a_s, 16)
        except ValueError:
            continue
        if not (TEXT_LO <= addr < TEXT_HI):
            bad_addr += 1

        for mo in pat_t1.finditer(op):
            val = int(mo.group(1), 16)
            if BASE <= val < END:
                off = val - BASE
                sites.append((off, addr, b, m, op, val))
                offset_counts[off] += 1

        for a in CTRL_NAMES:
            n = len(pats_ctrl[a].findall(op))
            if not n:
                continue
            rec = (addr, b, m, op)
            if a == '0x87f7e8':
                for _ in range(n):
                    pos_sites.append(rec)
                    mnem_raw[m] += 1
                    first = op.split(',')[0].strip().lower()
                    if m == 'mov' and first == 'ecx':
                        mnem_cat['mov ecx'] += 1
                    elif m == 'push':
                        mnem_cat['push'] += 1
                    else:
                        mnem_cat['其它 ' + m] += 1
            else:
                for _ in range(n):
                    neg_sites[a].append(rec)

        for a in OWNER_CANDIDATES:
            if pats_owner[a].search(op):
                owner_hits[a].append((addr, b, m, op))

        for o in T4_OFFS:
            n = len(pats_t4[o].findall(op))
            if n:
                rec = (addr, b, m, op)
                for _ in range(n):
                    t4_sites[o].append(rec)

sites.sort(key=lambda s: (s[0], s[1]))
by_off = collections.defaultdict(list)
for s in sites:
    by_off[s[0]].append(s)
offs = sorted(offset_counts)
oset = set(offs)


def site_line(s):
    off, addr, b, m, op, val = s
    return '  0x%08x  bytes=%s  %s %s  abs=0x%x  off=+0x%x' % (addr, b, m, op, val, off)


def plain_line(r):
    addr, b, m, op = r
    return '  0x%08x  bytes=%s  %s %s' % (addr, b, m, op)


emit('=== R278-A-SINGLETON cardA ===')
emit('binary: ra2bench/gamemd.exe  ImageBase=0x400000  .text=[0x401000,0x7e038d)')
emit('input: %s' % TSV)
emit('input sha256: %s' % sha256(TSV))
emit('input lines (measured): %d' % lines)
emit('script: %s' % __file__)
emit('script sha256: %s' % sha256(__file__))
emit('singleton=0x%x  T1 range=[0x%x,0x%x)  record0=0x%x stride=0x%x nrec=%d' %
     (BASE, BASE, END, BASE + REC0, STRIDE, NREC))
emit('T1 regex: (?<![0-9a-fA-FxX])0[xX]([0-9a-fA-F]{1,8})(?![0-9a-fA-F]) then range filter')

emit('')
emit('=== T1 absolute operand census ===')
emit('T1 total sites: %d ; unique offsets: %d' % (len(sites), len(offset_counts)))
if len(sites) > 200:
    emit('--- T1-A offset -> site count, complete, offset ascending ---')
    for o in offs:
        emit('  +0x%x  abs=0x%x  sites=%d' % (o, BASE + o, offset_counts[o]))
    emit('--- T1-B top 60 detail groups, site count descending then offset ascending ---')
    ranked = sorted(offset_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:60]
    for o, c in ranked:
        emit('  [off=+0x%x abs=0x%x sites=%d]' % (o, BASE + o, c))
        for s in by_off[o]:
            emit(site_line(s))
else:
    emit('--- T1 full detail, offset ascending (no truncation) ---')
    for o in offs:
        emit('  [off=+0x%x abs=0x%x sites=%d]' % (o, BASE + o, offset_counts[o]))
        for s in by_off[o]:
            emit(site_line(s))

emit('')
emit('=== T2 offset characterization ===')
in_rec = []
obj = []
for o in offs:
    if REC0 <= o < REC0 + NREC * STRIDE:
        d = o - REC0
        in_rec.append((o, d // STRIDE, d % STRIDE))
    else:
        obj.append(o)
emit('T2(a) in-record offsets: %d' % len(in_rec))
for o, ri, disp in in_rec:
    emit('  off=+0x%x abs=0x%x record=%d in-record disp=0x%x (record base=0x%x)' %
         (o, BASE + o, ri, disp, BASE + REC0 + ri * STRIDE))
emit('T2(b) object-level offsets outside [0x1544,0x5394): %d' % len(obj))
for o in obj:
    emit('  off=+0x%x abs=0x%x' % (o, BASE + o))

runs = []
for o in offs:
    if o - 4 in oset:
        continue
    r = [o]
    while r[-1] + 4 in oset:
        r.append(r[-1] + 4)
    if len(r) >= 4:
        runs.append(r)
emit('T2(c) maximal dword-adjacent runs with length >= 4: %d' % len(runs))
for r in runs:
    emit('  cluster offs: %s' % ', '.join('+0x%x' % x for x in r))
    for x in r:
        if REC0 <= x < REC0 + NREC * STRIDE:
            d = x - REC0
            emit('    off=+0x%x abs=0x%x record=%d in-record disp=0x%x' %
                 (x, BASE + x, d // STRIDE, d % STRIDE))
        else:
            emit('    off=+0x%x abs=0x%x object-level (no in-record displacement)' % (x, BASE + x))

emit('')
emit('=== T3 positive and negative controls ===')
emit('T3 positive control 0x87f7e8 sites: %d' % len(pos_sites))
for r in pos_sites:
    emit(plain_line(r))
emit('T3 raw mnemonic distribution:')
for m, c in sorted(mnem_raw.items(), key=lambda kv: (-kv[1], kv[0])):
    emit('  %s : %d' % (m, c))
emit('T3 categorized distribution:')
for k, c in sorted(mnem_cat.items(), key=lambda kv: (-kv[1], kv[0])):
    emit('  %s : %d' % (k, c))
emit('T3 negative controls:')
for a in CTRL_NAMES:
    if a == '0x87f7e8':
        continue
    rs = neg_sites[a]
    emit('  0x%s sites=%d' % (a[2:], len(rs)))
    for r in rs:
        emit(plain_line(r) + '   (outside T1 range; inspect object ownership)')
emit('T3 negative-control ownership probe (nearby bases as absolute operands):')
for a in OWNER_CANDIDATES:
    rs = owner_hits[a]
    emit('  0x%s sites=%d' % (a[2:], len(rs)))
    for r in rs[:12]:
        emit(plain_line(r))
    if len(rs) > 12:
        emit('    ... %d more' % (len(rs) - 12))

emit('')
emit('=== T4 known fields inside T1 offset set ===')
for o in T4_OFFS:
    c = offset_counts.get(o, 0)
    emit('  +0x%x abs=0x%x T1 sites=%d' % (o, BASE + o, c))
    if c:
        for s in by_off[o]:
            emit(site_line(s))
    else:
        emit('    无站点 (T1 range upper bound +0x5394 is exclusive; field is out of range)')
    emit('    full-table supplementary at 0x%x (not counted in T1): sites=%d' % (t4_abs[o], len(t4_sites[o])))
    for r in t4_sites[o]:
        emit(plain_line(r))

emit('')
emit('=== ASSERTIONS ===')
PASS = 0
FAIL = 0


def chk(cond, name, detail=''):
    global PASS, FAIL
    if cond:
        PASS += 1
        emit('PASS %s %s' % (name, detail))
    else:
        FAIL += 1
        emit('FAIL %s %s' % (name, detail))


chk(lines == EXPECT_LINES, 'A1 insn.tsv line count', 'measured=%d expected=%d' % (lines, EXPECT_LINES))
chk(bad_addr == 0, 'A2 all sites inside .text', 'out_of_text=%d' % bad_addr)
chk(len(sites) > 0, 'A3 T1 site count nonempty', 'sites=%d' % len(sites))
chk(all(BASE <= s[5] < END and s[0] == s[5] - BASE for s in sites),
    'A4 T1 range and offset arithmetic')
mismatch = []
for s in sites:
    try:
        ins = list(MD.disasm(bytes.fromhex(s[2]), s[1]))
    except Exception:
        ins = []
    if not ins or ins[0].mnemonic != s[3]:
        mismatch.append((s[1], s[2], s[3]))
chk(not mismatch, 'A5 capstone recheck of T1 mnemonics', 'mismatch=%d' % len(mismatch))
chk(len(in_rec) + len(obj) == len(offs), 'A6 T2 record/object partition', 'offsets=%d' % len(offs))
anchor = [r for r in pos_sites if r[0] == 0x40d190]
chk(bool(anchor) and anchor[0][1] == 'b9e8f78700',
    'A7 positive-control anchor at 0x40d190', 'found=%d bytes=%s' %
    (len(anchor), anchor[0][1] if anchor else 'none'))
chk(sum(mnem_cat.values()) == len(pos_sites), 'A8 positive-control distribution sum',
    'dist=%d sites=%d' % (sum(mnem_cat.values()), len(pos_sites)))
zero_ctrl = [a for a in neg_sites if a != '0x87f7ec']
nonzero_ctrl = [a for a in neg_sites if a != '0x87f7ec' and len(neg_sites[a])]
chk(all(len(neg_sites[a]) == 0 for a in zero_ctrl) and len(neg_sites['0x87f7ec']) == 6,
    'A9 negatives: four zero, 0x87f7ec measured exception (6 sites)',
    'counts=%s' % ','.join('%s:%d' % (a, len(neg_sites[a])) for a in sorted(neg_sites)))
chk(not nonzero_ctrl, 'A9b no other negative control nonzero', 'others=%s' % nonzero_ctrl)
t4_ok = True
for o in T4_OFFS:
    in_range = BASE <= t4_abs[o] < END
    membership = (o in offset_counts)
    expectation = in_range and len(t4_sites[o]) > 0
    if membership != expectation:
        t4_ok = False
chk(t4_ok, 'A10 T4 membership consistent with T1 range and full-table hits')
chk(sum(offset_counts.values()) == len(sites), 'A11 offset aggregation sum')

emit('')
emit('=== SUMMARY ===')
emit('T1 sites=%d ; T1 offsets=%d ; T2 in-record offsets=%d ; object-level offsets=%d ; dword runs>=4=%d'
     % (len(sites), len(offs), len(in_rec), len(obj), len(runs)))
emit('T3 positive=%d ; negative=%s' %
     (len(pos_sites), ','.join('%s:%d' % (a, len(neg_sites[a])) for a in sorted(neg_sites))))
emit('T4 ' + ' ; '.join('+0x%x:%d' % (o, offset_counts.get(o, 0)) for o in T4_OFFS))
emit('PASS=%d FAIL=%d' % (PASS, FAIL))

print('\n'.join(OUT))
