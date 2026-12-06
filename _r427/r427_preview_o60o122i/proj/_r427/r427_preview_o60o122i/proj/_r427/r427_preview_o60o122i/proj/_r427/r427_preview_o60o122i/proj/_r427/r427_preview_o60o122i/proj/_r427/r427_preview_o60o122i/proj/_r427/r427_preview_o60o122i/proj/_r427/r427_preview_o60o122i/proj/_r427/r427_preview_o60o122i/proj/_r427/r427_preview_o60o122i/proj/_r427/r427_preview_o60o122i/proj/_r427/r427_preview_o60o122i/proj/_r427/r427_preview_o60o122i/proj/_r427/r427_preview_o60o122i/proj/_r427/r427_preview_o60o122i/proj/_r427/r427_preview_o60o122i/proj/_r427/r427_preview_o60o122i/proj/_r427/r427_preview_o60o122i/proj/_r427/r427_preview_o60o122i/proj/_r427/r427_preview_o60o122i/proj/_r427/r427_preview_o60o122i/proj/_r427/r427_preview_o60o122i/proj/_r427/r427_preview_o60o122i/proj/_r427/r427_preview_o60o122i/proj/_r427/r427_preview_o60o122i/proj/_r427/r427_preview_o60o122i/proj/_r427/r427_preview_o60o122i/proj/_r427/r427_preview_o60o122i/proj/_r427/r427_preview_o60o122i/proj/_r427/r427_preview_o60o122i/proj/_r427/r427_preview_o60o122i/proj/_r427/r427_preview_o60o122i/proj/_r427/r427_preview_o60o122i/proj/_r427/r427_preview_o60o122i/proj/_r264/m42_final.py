import json, re, struct, collections, bisect, math, pefile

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
def D(va): return struct.unpack('<d', rd(va, 8))[0]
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
def shape(t):
    return re.sub(r'0x[0-9a-f]+', '#', t)

d = json.load(open('_r264/m35.json'))
recs = [{'f': I(r['f']), 'A': I(r['A']), 'B': I(r['B']), 'C': I(r['C']), 'W': I(r['W'])} for r in d['recs']]
recs.sort(key=lambda r: r['W'])
print('R1 records', len(recs))

# --- store census over the 1008 slots, byte + text ---
slots = set()
for r in recs: slots |= {r['A'], r['B'], r['C'], r['W']}
STORE = re.compile(r'^(mov|fstp|fst)\s+(?:QWORD PTR |DWORD PTR )?ds:0x([0-9a-f]+)')
stores = collections.defaultdict(list)
for a, t in ins:
    m = STORE.match(t)
    if m:
        g = int(m.group(2), 16)
        if g in slots: stores[g].append(a)
print('R2 slots with exactly 1 store: %d / %d ; with 0: %d ; with >1: %d'
      % (sum(1 for s in slots if len(stores.get(s, [])) == 1), len(slots),
         sum(1 for s in slots if not stores.get(s)), sum(1 for s in slots if len(stores.get(s, [])) > 1)))

# --- per-record producer shapes ---
def pshape(slot):
    fs = {func_of(a) for a in stores[slot]}
    return tuple(sorted(' ; '.join(shape(t) for t in body(f) if t not in ('nop', 'int3')) for f in fs))
for lab, key in (('A', 'A'), ('B', 'B'), ('C', 'C')):
    shp = collections.Counter(pshape(r[key]) for r in recs)
    top = shp.most_common(3)
    print('R3 %s producer-shape groups: %d ; top sizes %s' % (lab, len(shp), [n for n, _ in top]))
    k, n = top[0]
    print('     dominant n=%d shape=%s' % (n, (k if isinstance(k, str) else '')[:110]))
# C producer exact equality across records
cs = collections.Counter(pshape(r['C']) for r in recs)
print('R4 C producer shapes:', len(cs), 'counts', [n for n, _ in cs.most_common(4)])
# A/B per-record constants: distinct exact bit patterns
def consts(fs):
    RDC = re.compile(r'(fld|fmul|fsub|fdiv|fadd)\s+(?:QWORD PTR )?ds:0x([0-9a-f]{6,8})')
    out = []
    for f in fs:
        for t in body(f):
            m = RDC.search(t)
            if m: out.append(int(m.group(2), 16))
    return out
aprod = {r['A']: {func_of(a) for a in stores[r['A']]} for r in recs}
bprod = {r['B']: {func_of(a) for a in stores[r['B']]} for r in recs}
abits = collections.Counter()
for r in recs:
    cs2 = [c for c in consts(aprod[r['A']]) if c != 0x7e1730]
    for c in cs2: abits[rd(c, 8).hex()] += 1
print('R5 distinct A per-record constant bit patterns:', len(abits), 'value=%r' % D(int(list(abits)[0], 16) if False else 0x7e1700))
bbits = collections.Counter()
for r in recs:
    cs2 = [c for c in consts(bprod[r['B']]) if c != 0x7e1728]
    for c in cs2: bbits[rd(c, 8).hex()] += 1
print('R5 distinct B per-record constant bit patterns:', len(bbits))
print('R5 A multipliers: 0x7e1730=%r ; B multipliers: 0x7e1728=%r' % (D(0x7e1730), D(0x7e1728)))
print('R5 => A = 90 deg in rad = %r ; B = 60 deg in rad = %r ; A-B = 30 deg = %r'
      % (math.pi / 2, math.pi / 3, D(0x7e1700) * 30.0))
print('R6 C chain: pow(256,2)=%r ; 2*that=%r ; sqrt=%r ; sqrt(2*256*256)=%r'
      % (256.0 ** 2, 2 * 256.0 ** 2, math.sqrt(2 * 256.0 ** 2), 256 * math.sqrt(2)))
Wv = math.tan(math.pi / 6) * (256 * math.sqrt(2)) / 2
print('R7 implied W = trunc(tan(30deg) * C / 2) = trunc(%r) = %d (0x%x)' % (Wv, int(Wv), int(Wv)))
# fp32 path: sqrt helper returns float
Cv = struct.unpack('<f', struct.pack('<f', math.sqrt(2 * 256.0 ** 2)))[0]
print('R7 C as float32 = %r ; W then = trunc(%r) = %d' % (Cv, math.tan(math.pi / 6) * Cv / 2,
                                                          int(math.tan(math.pi / 6) * Cv / 2)))

# --- reader census: who reads A/B/C/W ---
READ = re.compile(r'ds:0x([0-9a-f]{6,8})')
readers = collections.defaultdict(set)
for a, t in ins:
    if STORE.match(t): continue
    for h in READ.findall(t):
        g = int(h, 16)
        if g in slots: readers[g].add(func_of(a))
for lab in ('A', 'B', 'C', 'W'):
    cnt = collections.Counter(len(readers.get(r[lab], ())) for r in recs)
    print('R8 %s reader-count hist %s' % (lab, cnt.most_common(5)))
# W readers should be exactly the 2 atan funcs
Wread = collections.Counter()
for r in recs:
    Wread[len(readers[r['W']])] += 1
bad = [(r['W'], sorted(readers[r['W']])) for r in recs if len(readers[r['W']]) != 2]
print('R8 W slots whose reader count != 2:', len(bad), [('%08x' % w, ['%08x' % f for f in f]) for w, f in bad[:3]])
# check reader functions are in startup table and come after the writer
t1 = struct.unpack('<%dI' % ((0x815da0 - 0x812004) // 4), rd(0x812004, 0x815da0 - 0x812004))
t2 = struct.unpack('<4I', rd(0x815dac, 16))
order = {}
for i, v in enumerate(list(t1) + list(t2)): order.setdefault(v, i)
viol = 0
for r in recs:
    ow = order.get(r['f'])
    for f in readers[r['W']]:
        if f not in order or ow is None or order[f] < ow: viol += 1
print('R9 startup-order violations (reader before writer):', viol)

# --- A/B/C readers: only its own W function? ---
for lab in ('A', 'B', 'C'):
    multi = [(r[lab], sorted(readers.get(r[lab], []))) for r in recs if readers.get(r[lab]) and readers[r[lab]] != {r['f']}]
    print('R10 %s slots read by someone other than own W-func: %d' % (lab, len(multi)),
          [('%08x' % s, ['%08x' % f for f in fs]) for s, fs in multi[:3]])
json.dump({'records': len(recs), 'store_unique': sum(1 for s in slots if len(stores.get(s, [])) == 1),
           'slots': len(slots), 'order_viol': viol,
           'W_values_predicted': int(Wv)}, open('_r264/m42.json', 'w'), indent=1)
