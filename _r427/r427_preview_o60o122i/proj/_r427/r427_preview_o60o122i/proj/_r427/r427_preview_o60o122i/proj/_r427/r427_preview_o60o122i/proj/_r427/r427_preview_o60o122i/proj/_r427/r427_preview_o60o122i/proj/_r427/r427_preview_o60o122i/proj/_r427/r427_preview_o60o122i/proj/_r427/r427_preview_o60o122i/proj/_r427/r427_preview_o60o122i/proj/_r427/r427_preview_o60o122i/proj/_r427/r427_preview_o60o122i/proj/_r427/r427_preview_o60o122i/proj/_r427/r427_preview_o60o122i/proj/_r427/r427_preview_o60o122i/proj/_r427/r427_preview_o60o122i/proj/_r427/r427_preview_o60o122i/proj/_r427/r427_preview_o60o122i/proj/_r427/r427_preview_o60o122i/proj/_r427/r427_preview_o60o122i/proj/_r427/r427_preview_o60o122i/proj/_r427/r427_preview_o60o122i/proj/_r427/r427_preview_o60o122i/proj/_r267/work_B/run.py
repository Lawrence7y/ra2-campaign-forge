import sys, re, random, subprocess

asm_path = sys.argv[1]
exe_path = sys.argv[2]
line_re = re.compile(r'^\s+([0-9a-fA-F]{6,8}):\t([0-9a-fA-F ]+?)\t\s*(.*?)\s*$')
hex_re = re.compile(r'0x([0-9a-fA-F]{6,8})|(?<![0-9a-zA-Z])([0-9a-fA-F]{6,8})(?![0-9a-zA-Z])')
cont_re = re.compile(r'^\s+[0-9a-fA-F]{2}( [0-9a-fA-F]{2})*\s*$')

insns = []
cur = None
with open(asm_path, 'r', errors='replace') as f:
    for ln in f:
        m = line_re.match(ln.rstrip('\n'))
        if m:
            cur = m.group(2).replace(' ', '')
            insns.append((int(m.group(1), 16), cur, m.group(3).strip()))
        elif cur is not None and cont_re.match(ln.strip()):
            cur += ln.strip().replace(' ', '')
            a, b, c = insns[-1]
            insns[-1] = (a, cur, c)

N = len(insns)
hx = lambda v: '0x%x' % v
SLOTS = [0x87e73c + 4 * i for i in range(9)]

lo, hi = insns[0][0], insns[-1][0]
rng = random.Random(20261117)
rand_targets = []
while len(rand_targets) < 200:
    t = rng.randrange(lo, hi) & ~3
    if t < lo:
        t += 4
    if t <= hi:
        rand_targets.append(t)

interest = set(SLOTS)
interest |= set(s + 0x1000 for s in SLOTS)
interest |= set(s + 2 for s in SLOTS)
interest |= set(rand_targets)

hits_by = {}
for i in range(N):
    vals = set()
    for a, b in hex_re.findall(insns[i][2]):
        vals.add(int(a if a else b, 16))
    for v in vals & interest:
        hits_by.setdefault(v, []).append(i)

def dest_of(mnem):
    parts = mnem.split(None, 1)
    op = parts[1] if len(parts) > 1 else ''
    return op.split(',')[0].strip() if op else ''

def classify(mnem, target):
    dest = dest_of(mnem)
    if re.search(r'0x%x\b' % target, dest, re.I) or re.search(r'\b%x\b' % target, dest, re.I):
        return 'W'
    return 'R'

def hits_for(target):
    out = []
    for i in hits_by.get(target, []):
        a, raw, mnem = insns[i]
        out.append((a, raw, mnem, classify(mnem, target)))
    return out

ends = set()
for i in range(N):
    s = insns[i][2].lower()
    if (re.match(r'^ret(\s|$)', s) or re.match(r'^ret\s+0x[0-9a-f]+', s)
            or re.match(r'^jmp\s+0x[0-9a-f]+', s)
            or re.match(r'^(nop|int3|db\s+0xcc)', s)):
        ends.add(i)

entry_of = [0] * N
cur_entry = insns[0][0]
for i in range(N):
    if i > 0 and (i - 1) in ends:
        cur_entry = insns[i][0]
    entry_of[i] = cur_entry

print('== input summary ==')
print('asm file: ' + asm_path)
print('exe file: ' + exe_path)
print('instructions parsed: %d' % N)
print('address range: %s .. %s' % (hx(lo), hx(hi)))

print()
print('== step 1: per-slot instruction hits ==')
slot_hits = {}
for si, t in enumerate(SLOTS):
    hits = hits_for(t)
    slot_hits[si] = hits
    ws = [h for h in hits if h[3] == 'W']
    rs = [h for h in hits if h[3] == 'R']
    print('slot %d addr %s: W=%d R=%d total=%d' % (si, hx(t), len(ws), len(rs), len(hits)))
    print('  W sites: ' + ', '.join(hx(h[0]) for h in ws))
    print('  R sites: ' + ', '.join(hx(h[0]) for h in rs))
    for a, raw, mnem, c in hits:
        print('    %s  %-24s %-4s %s' % (hx(a), raw, c, mnem))
print('  note: 0x87e73c and 0x87e75c write counts reported as-is above')

idx_by_addr = {insns[i][0]: i for i in range(N)}
reader_slots = {}
reader_sites = {}
for si, hits in slot_hits.items():
    for a, raw, mnem, c in hits:
        if c != 'R':
            continue
        idx = idx_by_addr.get(a)
        if idx is None:
            continue
        e = entry_of[idx]
        reader_slots.setdefault(e, set()).add(si)
        reader_sites.setdefault(e, []).append((a, si))

print()
print('== step 2: function entries and read slot-index sets ==')
print('reader function count: %d' % len(reader_slots))
for e in sorted(reader_slots):
    print('entry %s -> slots %s ; sites: %s' % (
        hx(e), sorted(reader_slots[e]),
        ', '.join('%s(idx %d)' % (hx(a), si) for a, si in sorted(reader_sites[e]))))

print()
print('== step 3: family aggregation by read slot set ==')
groups = {}
for e, idxs in reader_slots.items():
    groups.setdefault(tuple(sorted(idxs)), []).append(e)
for k in sorted(groups, key=lambda x: (len(x), x)):
    print('set %s: members=%d entries=%s' % (list(k), len(groups[k]), ', '.join(hx(x) for x in sorted(groups[k]))))
print('functions reading exactly 1 slot: %d' % sum(len(v) for k, v in groups.items() if len(k) == 1))
print('functions reading exactly 2 slots: %d' % sum(len(v) for k, v in groups.items() if len(k) == 2))
print('functions reading >=3 slots: %d' % sum(len(v) for k, v in groups.items() if len(k) >= 3))
print('largest read-set cardinality among functions: %d' % max((len(k) for k in groups), default=0))
print('largest group size: %d' % max((len(v) for v in groups.values()), default=0))

call_re = re.compile(r'^\s*(?:call|jmp)\s+0x([0-9a-fA-F]+)', re.I)
call_sites = {}
edges = {}
for i in range(N):
    m = call_re.match(insns[i][2])
    if not m:
        continue
    tgt = int(m.group(1), 16)
    if tgt in reader_slots:
        caller = entry_of[i]
        call_sites.setdefault(tgt, []).append((insns[i][0], caller))
        edges.setdefault((caller, tgt), []).append(insns[i][0])

print()
print('== step 4: direct call sites into reader functions ==')
for e in sorted(reader_slots):
    sites = call_sites.get(e, [])
    callers = set(c for _, c in sites)
    print('target %s: sites=%d callers=%d (%s)' % (hx(e), len(sites), len(callers), ', '.join(hx(x) for x in sorted(callers))))
triples = []
for (f1, f2), sites in sorted(edges.items()):
    if f1 not in reader_slots or f2 not in reader_slots:
        continue
    for i in sorted(reader_slots[f1]):
        for j in sorted(reader_slots[f2]):
            if i != j:
                triples.append((f1, i, f2, j, sites))
print('cross-slot direct-call edges count (F1->F2 with differing slot indices): %d' % len(triples))
for f1, i, f2, j, sites in triples[:40]:
    print('  (%s, %d) -> (%s, %d) call sites: %s' % (hx(f1), i, hx(f2), j, ', '.join(hx(x) for x in sites)))

print()
print('== step 5: per-slot unique-family test ==')
parent = {e: e for e in reader_slots}
def find(x):
    while parent[x] != x:
        parent[x] = parent[parent[x]]
        x = parent[x]
    return x
def union(a, b):
    ra, rb = find(a), find(b)
    if ra != rb:
        parent[rb] = ra
for e1 in reader_slots:
    for e2 in reader_slots:
        if e1 < e2 and reader_slots[e1] == reader_slots[e2]:
            union(e1, e2)
for a, b in edges:
    if a in parent and b in parent:
        union(a, b)
for si in range(9):
    funcs = sorted(e for e, idxs in reader_slots.items() if si in idxs)
    fam = set(find(e) for e in funcs)
    print('slot %d: readers=%d funcs=%s families=%d unique=%s' % (
        si, len(funcs), ', '.join(hx(e) for e in funcs), len(fam), str(len(fam) <= 1)))

print()
print('== step 6a: control +0x1000 (0x87f73c..0x87f75c) ==')
for si, t in enumerate(s + 0x1000 for s in SLOTS):
    hits = hits_for(t)
    ws = [h for h in hits if h[3] == 'W']
    rs = [h for h in hits if h[3] == 'R']
    print('slot %d addr %s: W=%d R=%d total=%d W_sites=%s R_sites=%s' % (
        si, hx(t), len(ws), len(rs), len(hits),
        ','.join(hx(h[0]) for h in ws), ','.join(hx(h[0]) for h in rs)))

print()
print('== step 6b: 200 random aligned .text addresses baseline ==')
counts = [len(hits_by.get(t, [])) for t in rand_targets]
print('samples=200 avg_hits=%.4f max=%d nonzero=%d' % (sum(counts) / 200.0, max(counts), sum(1 for c in counts if c > 0)))

print()
print('== step 6c: +2 misaligned slot addresses ==')
for si, t in enumerate(s + 2 for s in SLOTS):
    hits = hits_for(t)
    ws = [h for h in hits if h[3] == 'W']
    rs = [h for h in hits if h[3] == 'R']
    print('slot %d addr %s: W=%d R=%d total=%d W_sites=%s R_sites=%s' % (
        si, hx(t), len(ws), len(rs), len(hits),
        ','.join(hx(h[0]) for h in ws), ','.join(hx(h[0]) for h in rs)))

print()
print('== step 7: objdump cross-check on 3 reader functions ==')
chosen = sorted(reader_slots)[:3]
for e in chosen:
    try:
        out = subprocess.check_output(
            ['i686-w64-mingw32-objdump', '-d', '--start-address=%d' % e, '--stop-address=%d' % (e + 0x200), exe_path],
            stderr=subprocess.STDOUT, text=True, errors='replace', timeout=120)
    except Exception as ex:
        print('entry %s: objdump failed: %s' % (hx(e), ex))
        continue
    got = {}
    for ln in out.splitlines():
        mm = re.match(r'^\s*([0-9a-fA-F]+):', ln)
        if not mm:
            continue
        a = int(mm.group(1), 16)
        for t in SLOTS:
            if re.search(r'0x%x' % t, ln, re.I):
                got.setdefault(a, []).append(t)
    asm_sites = set(a for a, si in reader_sites.get(e, []))
    chk_sites = set(got.keys())
    print('entry %s: asm_reader_sites=%s objdump_sites=%s consistent=%s' % (
        hx(e), sorted(hx(x) for x in asm_sites), sorted(hx(x) for x in chk_sites), str(asm_sites == chk_sites)))
    for a in sorted(chk_sites - asm_sites):
        print('  extra objdump site %s: %s' % (hx(a), got[a]))
    for a in sorted(asm_sites - chk_sites):
        print('  missing objdump site %s' % hx(a))

print()
print('== done ==')
