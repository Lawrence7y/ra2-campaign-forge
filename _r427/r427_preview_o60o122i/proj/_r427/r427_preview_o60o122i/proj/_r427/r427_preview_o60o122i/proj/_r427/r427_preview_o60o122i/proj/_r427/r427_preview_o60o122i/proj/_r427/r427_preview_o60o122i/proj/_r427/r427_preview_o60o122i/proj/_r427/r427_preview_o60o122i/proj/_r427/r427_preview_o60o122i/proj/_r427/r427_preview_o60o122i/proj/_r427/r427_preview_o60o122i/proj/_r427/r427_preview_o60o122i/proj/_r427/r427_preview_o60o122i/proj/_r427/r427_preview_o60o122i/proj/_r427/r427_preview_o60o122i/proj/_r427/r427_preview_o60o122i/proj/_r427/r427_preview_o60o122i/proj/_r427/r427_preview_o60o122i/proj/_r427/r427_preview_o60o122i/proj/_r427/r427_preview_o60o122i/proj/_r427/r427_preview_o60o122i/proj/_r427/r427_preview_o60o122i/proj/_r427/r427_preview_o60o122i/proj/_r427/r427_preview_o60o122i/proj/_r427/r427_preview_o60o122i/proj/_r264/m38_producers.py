import json, re, struct, collections, bisect, pefile

EXE = 'ra2bench/gamemd.exe'
pe = pefile.PE(EXE, fast_load=True); IB = pe.OPTIONAL_HEADER.ImageBase
data = pe.__data__
secs = [(s.Name.rstrip(b'\0').decode(), IB + s.VirtualAddress, s.Misc_VirtualSize,
         s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def rd(va, n):
    for nm, rva, vs, pr, rs in secs:
        if rva <= va < rva + vs:
            o = pr + (va - rva)
            return data[o:o + n]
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
def func_of(a):
    k = bisect.bisect_right(fsl, a) - 1
    return fsl[k] if k >= 0 else None
def body(f):
    k = fidx[f]; end = fsl[k + 1] if k + 1 < len(fsl) else TBASE + N
    return [ins[j][1] for j in range(bisect.bisect_left(A, f), bisect.bisect_left(A, end))]

d = json.load(open('_r264/m35.json'))
recs = [{'f': I(r['f']), 'A': I(r['A']), 'B': I(r['B']), 'C': I(r['C']), 'W': I(r['W'])} for r in d['recs']]
recs.sort(key=lambda r: r['W'])

STORE = re.compile(r'^(mov|fstp|fst)\s+(?:QWORD PTR |DWORD PTR )?ds:0x([0-9a-f]+)')
RDCONST = re.compile(r'(fld|fmul|fsub|fdiv|fadd)\s+(?:QWORD PTR )?ds:0x([0-9a-f]{6,8})')
# producers per slot: scan whole .text once
want = set()
for r in recs: want |= {r['A'], r['B'], r['C'], r['W']}
prod = collections.defaultdict(list)
for a, t in ins:
    if 'ds:0x' not in t: continue
    m = STORE.match(t)
    if m:
        g = int(m.group(2), 16)
        if g in want: prod[g].append(a)

print('slots with stores:', len(prod), '/', len(want))
cnt = collections.Counter(len(v) for v in prod.values())
print('stores per slot hist', cnt.most_common(6))

# per record: producer functions of A,B,C and the constant operands they use
out = []
for r in recs[:6] + recs[-3:]:
    row = {'W': '%08x' % r['W']}
    for lab in ('A', 'B', 'C', 'W'):
        fs = sorted({func_of(a) for a in prod.get(r[lab], [])})
        consts = []
        for f in fs:
            for t in body(f):
                mm = RDCONST.search(t)
                if mm: consts.append(mm.group(2))
        row[lab] = {'n_store': len(prod.get(r[lab], [])), 'funcs': ['%08x' % f for f in fs],
                    'consts': sorted(set(consts))}
    out.append(row)
for row in out:
    print(row['W'])
    for lab in ('A', 'B', 'C', 'W'):
        print('   %s n=%d funcs=%s consts=%s' % (lab, row[lab]['n_store'], row[lab]['funcs'], row[lab]['consts']))

# global pattern of constants across all 252 records for each label
pat_all = {}
for lab in ('A', 'B', 'C'):
    c = collections.Counter()
    for r in recs:
        fs = sorted({func_of(a) for a in prod.get(r[lab], [])})
        consts = tuple(sorted({RDCONST.search(t).group(2) for f in fs for t in body(f) if RDCONST.search(t)}))
        c[consts] += 1
    pat_all[lab] = [[n, list(k)] for k, n in c.most_common(6)]
    print('%s constant patterns %s' % (lab, pat_all[lab]))

print('--- helper values')
for va in (0x7e1700, 0x7e1708, 0x7e1710, 0x7e1718, 0x7e1720, 0x7e1728, 0x7e1730, 0x7e1738, 0x7e1740, 0x7e16f8):
    print('   %08x = %r' % (va, DBL(va)))
for a in (0x7c8fb0, 0x4cac40):
    k = bisect.bisect_left(A, a)
    print('--- %08x body:' % a)
    for j in range(k, min(len(A), k + 22)):
        print('    %08x  %s' % (ins[j][0], ins[j][1]))

# region occupancy: which globals live strictly between W[i] and A[i+1]
avail = []
for i in range(len(recs) - 1):
    lo, hi = recs[i]['W'], recs[i + 1]['A']
    avail.append((hex(lo), hex(hi), hi - lo))
print('--- gap sizes W[i]->A[i+1] sample', avail[:6])
glob_all = sorted({int(x, 16) for a, t in ins for x in re.findall(r'ds:0x([0-9a-f]{6,8})', t)})
print('distinct globals referenced in .text:', len(glob_all))
for i in range(3):
    lo, hi = recs[i]['W'], recs[i + 1]['A']
    inside = [g for g in glob_all if lo < g < hi]
    print('gap %d (%08x..%08x): %d referenced globals, e.g. %s' % (i, lo, hi, len(inside), ['%08x' % g for g in inside[:8]]))
json.dump({'patterns': pat_all, 'rows': out}, open('_r264/m38.json', 'w'), indent=1)
