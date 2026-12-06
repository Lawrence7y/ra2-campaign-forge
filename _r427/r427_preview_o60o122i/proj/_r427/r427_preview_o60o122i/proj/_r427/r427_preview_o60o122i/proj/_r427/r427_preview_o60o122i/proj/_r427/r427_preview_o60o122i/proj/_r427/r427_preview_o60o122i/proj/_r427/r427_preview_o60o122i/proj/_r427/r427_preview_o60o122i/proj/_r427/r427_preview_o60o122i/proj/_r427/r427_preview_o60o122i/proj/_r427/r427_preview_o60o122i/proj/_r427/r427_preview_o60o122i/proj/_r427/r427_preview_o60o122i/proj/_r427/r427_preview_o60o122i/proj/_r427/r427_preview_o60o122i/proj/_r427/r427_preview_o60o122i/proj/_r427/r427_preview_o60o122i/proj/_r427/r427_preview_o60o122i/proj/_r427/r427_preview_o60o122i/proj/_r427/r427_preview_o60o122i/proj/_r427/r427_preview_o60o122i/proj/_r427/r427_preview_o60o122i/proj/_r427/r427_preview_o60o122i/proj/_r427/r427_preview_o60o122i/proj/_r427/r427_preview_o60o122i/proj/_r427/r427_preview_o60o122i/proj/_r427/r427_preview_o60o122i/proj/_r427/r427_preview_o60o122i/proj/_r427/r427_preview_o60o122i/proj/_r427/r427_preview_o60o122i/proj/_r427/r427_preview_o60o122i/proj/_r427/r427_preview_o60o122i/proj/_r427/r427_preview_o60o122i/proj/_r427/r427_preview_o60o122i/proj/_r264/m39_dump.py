import json, re, struct, collections, bisect, pefile

EXE = 'ra2bench/gamemd.exe'
pe = pefile.PE(EXE, fast_load=True); IB = pe.OPTIONAL_HEADER.ImageBase
data = pe.__data__
secs = [(s.Name.rstrip(b'\0').decode(), IB + s.VirtualAddress, s.Misc_VirtualSize,
         s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def rd(va, n):
    for nm, rva, vs, pr, rs in secs:
        if rva <= va < rva + vs:
            o = pr + (va - rva); return data[o:o + n]
    return b''
def DBL(va): return struct.unpack('<d', rd(va, 8))[0]
def I(x): return x if isinstance(x, int) else int(str(x), 16)
TX = secs[0]; TBASE, TVS, TPR, TRS = TX[1], TX[2], TX[3], TX[4]
raw = data[TPR:TPR + TRS]; N = len(raw)
pat = re.compile(r'^  ([0-9a-f]{6,8}):\t([0-9a-f ]{2,40}?)\s+\t(.*)$')
ins = []
for ln in open('/tmp/text_r264_a.txt', errors='replace'):
    m = pat.match(ln)
    if m: ins.append((int(m.group(1), 16), m.group(3).strip()))
ins.sort(); A = [a for a, _ in ins]
def mnem(t): return t.split()[0] if t else ''
fstarts = set()
for i in range(len(ins) - 1):
    if mnem(ins[i][1]) in ('ret', 'int3'):
        j = i + 1
        while j < len(ins) and mnem(ins[j][1]) in ('nop', 'int3'): j += 1
        if j < len(ins): fstarts.add(ins[j][0])
fsl = sorted(fstarts); fidx = {f: i for i, f in enumerate(fsl)}
def dump(f, label=''):
    k = fidx[f]; end = fsl[k + 1]
    out = []
    for j in range(bisect.bisect_left(A, f), bisect.bisect_left(A, end)):
        t = ins[j][1]
        if t in ('nop', 'int3'): continue
        out.append('   %08x  %s' % (ins[j][0], t))
    return out

d = json.load(open('_r264/m35.json'))
recs = [{'f': I(r['f']), 'A': I(r['A']), 'B': I(r['B']), 'C': I(r['C']), 'W': I(r['W'])} for r in d['recs']]
recs.sort(key=lambda r: r['W'])
# producer funcs from previous run
print('=== 0x4cac40 body')
for x in dump(0x4cac40): print(x)
print('=== 0x7c8fb0 body (first 40)')
for x in dump(0x7c8fb0)[:40]: print(x)

# producer functions per label across all records (map label-slot -> func)
STORE = re.compile(r'^(mov|fstp|fst)\s+(?:QWORD PTR |DWORD PTR )?ds:0x([0-9a-f]+)')
prod = {}
for a, t in ins:
    m = STORE.match(t)
    if m:
        g = int(m.group(2), 16)
        prod.setdefault(g, []).append(a)
def func_of(a):
    k = bisect.bisect_right(fsl, a) - 1
    return fsl[k] if k >= 0 else None
prodmap = {g: {func_of(a) for a in v} for g, v in prod.items()}
print('=== record 0..2 producers full disassembly')
for r in recs[:3]:
    for lab in ('A', 'B', 'C', 'W'):
        fs = sorted(prodmap[r[lab]])
        print('  record W=%08x label %s slot %08x producers %s' % (r['W'], lab, r[lab], ['%08x' % f for f in fs]))
        for f in fs:
            for x in dump(f)[:12]: print('    ', x)
print('=== per-record A/B constants')
RDCONST = re.compile(r'(fld|fmul|fsub|fdiv|fadd)\s+(?:QWORD PTR )?ds:0x([0-9a-f]{6,8})')
rows = []
for r in recs:
    row = {'W': r['W']}
    for lab in ('A', 'B', 'C'):
        cs = []
        for f in sorted(prodmap[r[lab]]):
            for t in [ins[j][1] for j in range(bisect.bisect_left(A, f), bisect.bisect_left(A, fsl[fidx[f] + 1]))]:
                m = RDCONST.search(t)
                if m: cs.append(int(m.group(2), 16))
        row[lab] = cs
    rows.append(row)
cc = collections.Counter(tuple(x['A']) for x in rows)
print('A const tuples', [[n, ['%08x' % v for v in k]] for k, n in cc.most_common(5)])
print('first 8 records raw const lists:')
for row, r in list(zip(rows, recs))[:8]:
    print('  W=%08x A=%s B=%s C=%s' % (row['W'], ['%08x' % v for v in row['A']],
          ['%08x' % v for v in row['B']], ['%08x' % v for v in row['C']]))
vals = {}
for row in rows:
    for lab in ('A', 'B', 'C'):
        for v in row[lab]: vals[v] = DBL(v)
print('distinct constants used by producers:', len(vals))
for v in sorted(vals): print('   %08x = %r' % (v, vals[v]))
json.dump({'consts': {('%08x' % k): v for k, v in vals.items()},
           'rows': [{'W': '%08x' % x['W'], 'A': ['%08x' % v for v in x['A']],
                     'B': ['%08x' % v for v in x['B']], 'C': ['%08x' % v for v in x['C']]} for x in rows]},
          open('_r264/m39.json', 'w'), indent=1)
